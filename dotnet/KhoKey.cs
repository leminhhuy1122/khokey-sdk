using System.Globalization;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.OpenSsl;

public sealed class LicenseError(string code, int status = 0) : Exception(code)
{
    public int Status { get; } = status;
}

/// <summary>
/// Online KHO KEY .NET client with optional Windows DPAPI (CurrentUser) session persistence
/// and opt-in Ed25519 JWS offline fallback on restore connectivity loss or timeout.
/// When <c>sessionFile</c> is provided, one process must own the file at a time (enforced via an
/// exclusive sibling lock file released on <see cref="Dispose"/>).
/// </summary>
public sealed class KhoKey : IDisposable
{
    private const int SessionSchemaVersion = 1;
    private const int MaxSessionBytes = 128 * 1024;
    private const int CryptProtectUiForbidden = 0x1;
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("khokey-dotnet-dpapi-session-v1");

    private static readonly Uri DefaultBaseUri = new("https://api.khokey.xyz/api/v1/licenses/");
    private static readonly HttpClient DefaultHttp = new(new HttpClientHandler { AllowAutoRedirect = false })
    {
        BaseAddress = DefaultBaseUri,
        Timeout = TimeSpan.FromSeconds(10)
    };
    private static readonly HashSet<string> TerminalClearReasons = new(StringComparer.Ordinal)
    {
        "LICENSE_REVOKED",
        "LICENSE_ARCHIVED",
        "ACTIVATION_INACTIVE",
        "PRODUCT_MISMATCH",
        "PRODUCT_DISCONTINUED",
        "BINDING_MISMATCH",
        "REFRESH_TOKEN_REUSE_DETECTED",
    };

    private sealed record CachedOfflineKey(string KeyId, string Status, string PublicKeyPem);
    private sealed record OfflineCache(string Token, CachedOfflineKey Key, long LastSeen);
    private sealed record Session(string Id, string LicenseId, string Access, string Refresh, OfflineCache? Offline = null);
    private sealed record VerifiedOfflineClaims(
        string LicenseId,
        string LicenseStatus,
        bool InGracePeriod,
        string OfflineValidUntil,
        JsonObject Entitlements);

    private readonly HttpClient http;
    private readonly Uri baseUri;
    private readonly Uri publicKeysUri;
    private readonly string apiHost;
    private readonly string product;
    private readonly string device;
    private readonly string installation;
    private readonly string? account;
    private readonly string? domain;
    private readonly JsonObject binding;
    private readonly string? sessionFile;
    private readonly FileStream? lockStream;
    private readonly SemaphoreSlim gate = new(1, 1);

    private Session? session;
    private bool disposed;

    public KhoKey(
        JsonNode config,
        string device,
        string installation,
        string? account = null,
        string? domain = null,
        string? sessionFile = null,
        HttpClient? httpClient = null)
    {
        product = Field(config, "productCode").Trim();
        var cleanDevice = device?.Trim() ?? "";
        var cleanInstallation = installation?.Trim() ?? "";
        var cleanAccount = string.IsNullOrWhiteSpace(account) ? null : account.Trim();
        var cleanDomain = string.IsNullOrWhiteSpace(domain) ? null : domain.Trim().ToLowerInvariant();

        if (string.IsNullOrWhiteSpace(cleanDevice) || string.IsNullOrWhiteSpace(cleanInstallation)
            || (config["requireAccountId"]?.GetValue<bool>() == true && cleanAccount is null)
            || (config["requireDomainMatch"]?.GetValue<bool>() == true && cleanDomain is null))
            throw new LicenseError("MISSING_BINDING");

        http = httpClient ?? DefaultHttp;
        baseUri = NormalizeBaseUri(http.BaseAddress ?? DefaultBaseUri);
        apiHost = FormatApiHost(baseUri);
        publicKeysUri = new Uri(new Uri(apiHost + "/", UriKind.Absolute), "api/v1/security/public-keys");

        this.device = cleanDevice;
        this.installation = cleanInstallation;
        this.account = cleanAccount;
        this.domain = cleanDomain;

        binding = new JsonObject
        {
            ["deviceFingerprint"] = cleanDevice,
            ["installationId"] = cleanInstallation
        };
        if (cleanAccount is not null && config["requireAccountId"]?.GetValue<bool>() != false)
            binding["accountId"] = cleanAccount;
        if (cleanDomain is not null && config["requireDomainMatch"]?.GetValue<bool>() != false)
            binding["domain"] = cleanDomain;

        if (sessionFile is not null)
        {
            if (!OperatingSystem.IsWindows())
                throw new LicenseError("SESSION_STORAGE_UNSUPPORTED");

            var validatedPath = ValidateSessionPath(sessionFile);
            this.sessionFile = validatedPath;
            lockStream = AcquireSingleProcessLock(validatedPath);
        }
    }

    public bool HasSessionFile => sessionFile is not null && File.Exists(sessionFile);

    /// <summary>
    /// Verified offline entitlements map populated strictly when <see cref="RestoreAsync(bool)"/>
    /// succeeds via offline Ed25519 verification; always <c>null</c> after online operations.
    /// </summary>
    public JsonObject? OfflineEntitlements { get; private set; }

    private static Uri NormalizeBaseUri(Uri candidate)
    {
        if (!candidate.IsAbsoluteUri || !string.IsNullOrEmpty(candidate.UserInfo)
            || !string.IsNullOrEmpty(candidate.Query) || !string.IsNullOrEmpty(candidate.Fragment))
            throw new LicenseError("INVALID_API_HOST");

        var scheme = candidate.Scheme.ToLowerInvariant();
        var host = candidate.IdnHost.ToLowerInvariant();
        var isLoopback = host is "localhost" or "127.0.0.1" or "::1" or "[::1]";
        if (scheme != "https" && !(scheme == "http" && isLoopback))
            throw new LicenseError("INVALID_API_HOST");

        var raw = candidate.GetLeftPart(UriPartial.Path);
        if (!raw.EndsWith('/')) raw += "/";
        return new Uri(raw, UriKind.Absolute);
    }

    private static string FormatApiHost(Uri uri)
    {
        var host = uri.IdnHost.ToLowerInvariant();
        if (host.Contains(':') && !host.StartsWith('[')) host = $"[{host}]";
        return uri.IsDefaultPort
            ? $"{uri.Scheme.ToLowerInvariant()}://{host}"
            : $"{uri.Scheme.ToLowerInvariant()}://{host}:{uri.Port}";
    }

    private static string ValidateSessionPath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath) || rawPath.IndexOf('\0') >= 0)
            throw new LicenseError("INVALID_SESSION_PATH");

        var trimmed = rawPath.Trim();
        if (!Path.IsPathFullyQualified(trimmed))
            throw new LicenseError("INVALID_SESSION_PATH");

        string fullPath;
        try { fullPath = Path.GetFullPath(trimmed); }
        catch { throw new LicenseError("INVALID_SESSION_PATH"); }

        if (string.IsNullOrWhiteSpace(Path.GetFileName(fullPath)) || Directory.Exists(fullPath))
            throw new LicenseError("INVALID_SESSION_PATH");

        var dir = Path.GetDirectoryName(fullPath);
        if (string.IsNullOrWhiteSpace(dir))
            throw new LicenseError("INVALID_SESSION_PATH");

        if (File.Exists(fullPath) && File.GetAttributes(fullPath).HasFlag(FileAttributes.ReparsePoint))
            throw new LicenseError("INVALID_SESSION_PATH");

        return fullPath;
    }

    private static FileStream AcquireSingleProcessLock(string validatedSessionPath)
    {
        var dir = Path.GetDirectoryName(validatedSessionPath)!;
        try
        {
            Directory.CreateDirectory(dir);
            var lockPath = validatedSessionPath + ".lock";
            if (File.Exists(lockPath) && File.GetAttributes(lockPath).HasFlag(FileAttributes.ReparsePoint))
                throw new LicenseError("INVALID_SESSION_PATH");

            return new FileStream(
                lockPath,
                FileMode.OpenOrCreate,
                FileAccess.ReadWrite,
                FileShare.None,
                bufferSize: 1,
                FileOptions.DeleteOnClose);
        }
        catch (LicenseError) { throw; }
        catch (IOException) { throw new LicenseError("SESSION_LOCKED"); }
        catch (UnauthorizedAccessException) { throw new LicenseError("SESSION_LOCKED"); }
    }

    private static string Field(JsonNode? obj, string key) =>
        obj?[key] is JsonValue v && v.TryGetValue<string>(out var s) && !string.IsNullOrWhiteSpace(s)
            ? s
            : throw new LicenseError("INVALID_RESPONSE");

    private static string? OptionalString(JsonObject obj, string key)
    {
        if (!obj.TryGetPropertyValue(key, out var node) || node is null) return null;
        return node is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
    }

    private static bool TryGetWholeInt64(JsonNode? node, out long value)
    {
        value = 0;
        return node is JsonValue v && v.TryGetValue(out value);
    }

    private static string NormalizeFingerprint(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        foreach (var ch in raw)
        {
            if (!char.IsWhiteSpace(ch)) sb.Append(char.ToLowerInvariant(ch));
        }
        return sb.ToString();
    }

    private static string ComputeFingerprintSha256Hex(string rawFingerprint)
    {
        var normalized = NormalizeFingerprint(rawFingerprint);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static bool FixedTimeEqualsString(string a, string b)
    {
        var ba = Encoding.UTF8.GetBytes(a);
        var bb = Encoding.UTF8.GetBytes(b);
        return ba.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ba, bb);
    }

    private static byte[] StrictBase64UrlDecode(string segment)
    {
        if (string.IsNullOrEmpty(segment) || segment.Length % 4 == 1)
            throw new LicenseError("ONLINE_REQUIRED");

        foreach (var ch in segment)
        {
            var valid = (ch >= 'A' && ch <= 'Z')
                || (ch >= 'a' && ch <= 'z')
                || (ch >= '0' && ch <= '9')
                || ch == '-'
                || ch == '_';
            if (!valid) throw new LicenseError("ONLINE_REQUIRED");
        }

        var padded = segment.Replace('-', '+').Replace('_', '/');
        var padLen = (4 - (padded.Length % 4)) % 4;
        if (padLen > 0) padded += new string('=', padLen);
        return Convert.FromBase64String(padded);
    }

    private static bool ContainsException<T>(Exception? ex) where T : Exception
    {
        for (var cur = ex; cur is not null; cur = cur.InnerException)
            if (cur is T) return true;
        return false;
    }

    private static bool IsConnectivityOrTimeoutError(Exception ex)
    {
        if (ex is LicenseError or JsonException) return false;
        if (ContainsException<AuthenticationException>(ex)) return false;
        if (ex is TaskCanceledException or TimeoutException) return true;

        if (ex is HttpRequestException hre)
        {
            if (hre.StatusCode is not null) return false;
            if (hre.HttpRequestError == HttpRequestError.SecureConnectionError) return false;
            if (hre.HttpRequestError is HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError)
                return true;
            return ContainsException<SocketException>(hre) || ContainsException<TimeoutException>(hre);
        }

        return ex is SocketException;
    }

    private static Ed25519PublicKeyParameters ParseEd25519PublicKey(string pem)
    {
        if (string.IsNullOrWhiteSpace(pem)) throw new LicenseError("ONLINE_REQUIRED");
        using var reader = new StringReader(pem);
        var pemReader = new PemReader(reader);
        var obj = pemReader.ReadObject();
        return obj as Ed25519PublicKeyParameters ?? throw new LicenseError("ONLINE_REQUIRED");
    }

    private static VerifiedOfflineClaims VerifyOfflineClaims(
        Session target,
        string expectedProductCode,
        string expectedDeviceFingerprint,
        long nowUnixSeconds)
    {
        var cached = target.Offline ?? throw new LicenseError("ONLINE_REQUIRED");
        if (string.IsNullOrWhiteSpace(cached.Token)
            || string.IsNullOrWhiteSpace(cached.Key.KeyId)
            || string.IsNullOrWhiteSpace(cached.Key.PublicKeyPem)
            || (cached.Key.Status != "ACTIVE" && cached.Key.Status != "VERIFY_ONLY")
            || cached.LastSeen <= 0)
        {
            throw new LicenseError("ONLINE_REQUIRED");
        }

        var parts = cached.Token.Split('.');
        if (parts.Length != 3) throw new LicenseError("ONLINE_REQUIRED");

        JsonObject header;
        JsonObject claims;
        byte[] sigBytes;
        try
        {
            header = JsonNode.Parse(StrictBase64UrlDecode(parts[0])) as JsonObject ?? throw new LicenseError("ONLINE_REQUIRED");
            claims = JsonNode.Parse(StrictBase64UrlDecode(parts[1])) as JsonObject ?? throw new LicenseError("ONLINE_REQUIRED");
            sigBytes = StrictBase64UrlDecode(parts[2]);
        }
        catch (LicenseError) { throw; }
        catch { throw new LicenseError("ONLINE_REQUIRED"); }

        if (sigBytes.Length != 64) throw new LicenseError("ONLINE_REQUIRED");

        var alg = OptionalString(header, "alg");
        var typ = OptionalString(header, "typ");
        var kid = OptionalString(header, "kid");
        if (!string.Equals(alg, "EdDSA", StringComparison.Ordinal)
            || !string.Equals(typ, "KK-OFFLINE+JWT", StringComparison.Ordinal)
            || string.IsNullOrWhiteSpace(kid)
            || !string.Equals(kid, cached.Key.KeyId, StringComparison.Ordinal))
        {
            throw new LicenseError("ONLINE_REQUIRED");
        }

        try
        {
            var pubKey = ParseEd25519PublicKey(cached.Key.PublicKeyPem);
            var signingInput = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
            var verifier = new Ed25519Signer();
            verifier.Init(false, pubKey);
            verifier.BlockUpdate(signingInput, 0, signingInput.Length);
            if (!verifier.VerifySignature(sigBytes))
                throw new LicenseError("ONLINE_REQUIRED");
        }
        catch (LicenseError) { throw; }
        catch { throw new LicenseError("ONLINE_REQUIRED"); }

        var iss = OptionalString(claims, "iss");
        var sub = OptionalString(claims, "sub");
        var activationId = OptionalString(claims, "activationId");
        var licenseId = OptionalString(claims, "licenseId");
        var claimProductCode = OptionalString(claims, "productCode");
        var licenseStatus = OptionalString(claims, "licenseStatus");
        var claimFpHash = OptionalString(claims, "deviceFingerprintHash");
        var offlineValidUntil = OptionalString(claims, "offlineValidUntil");

        if (!string.Equals(iss, "khokey-platform", StringComparison.Ordinal)
            || !string.Equals(activationId, target.Id, StringComparison.Ordinal)
            || !string.Equals(sub, target.Id, StringComparison.Ordinal)
            || !string.Equals(licenseId, target.LicenseId, StringComparison.Ordinal)
            || !string.Equals(claimProductCode, expectedProductCode, StringComparison.Ordinal)
            || (licenseStatus != "ACTIVE" && licenseStatus != "GRACE_PERIOD")
            || string.IsNullOrWhiteSpace(claimFpHash)
            || string.IsNullOrWhiteSpace(offlineValidUntil))
        {
            throw new LicenseError("ONLINE_REQUIRED");
        }

        var expectedFpHash = ComputeFingerprintSha256Hex(expectedDeviceFingerprint);
        if (!FixedTimeEqualsString(expectedFpHash, claimFpHash))
            throw new LicenseError("ONLINE_REQUIRED");

        if (!TryGetWholeInt64(claims["iat"], out var iat)
            || !TryGetWholeInt64(claims["nbf"], out var nbf)
            || !TryGetWholeInt64(claims["exp"], out var exp)
            || !TryGetWholeInt64(claims["maxClockSkewMinutes"], out var skewMinutes)
            || skewMinutes < 0)
        {
            throw new LicenseError("ONLINE_REQUIRED");
        }

        if (!DateTimeOffset.TryParse(
                offlineValidUntil,
                CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind,
                out var parsedValidUntil)
            || parsedValidUntil.ToUnixTimeSeconds() != exp)
        {
            throw new LicenseError("ONLINE_REQUIRED");
        }

        if (nowUnixSeconds < nbf || nowUnixSeconds >= exp)
            throw new LicenseError("ONLINE_REQUIRED");

        var skewSeconds = skewMinutes * 60L;
        var referenceFloor = Math.Max(iat, cached.LastSeen);
        if (nowUnixSeconds + skewSeconds < referenceFloor)
            throw new LicenseError("ONLINE_REQUIRED");

        if (claims["entitlements"] is not JsonObject entitlements)
            throw new LicenseError("ONLINE_REQUIRED");

        var inGracePeriod = claims["inGracePeriod"] is JsonValue g && g.TryGetValue<bool>(out var gb) && gb;
        return new VerifiedOfflineClaims(
            licenseId!,
            licenseStatus!,
            inGracePeriod,
            offlineValidUntil!,
            entitlements.DeepClone().AsObject());
    }

    private void EnsureNotDisposed()
    {
        if (disposed) throw new ObjectDisposedException(nameof(KhoKey));
    }

    private void DeleteSessionFile()
    {
        if (sessionFile is null) return;
        try
        {
            if (File.Exists(sessionFile))
            {
                if (File.GetAttributes(sessionFile).HasFlag(FileAttributes.ReparsePoint))
                    throw new LicenseError("INVALID_SESSION_PATH");
                File.Delete(sessionFile);
            }
        }
        catch (LicenseError) { throw; }
        catch (Exception) { throw new LicenseError("SESSION_SAVE_FAILED"); }
    }

    private void SaveSessionAtomically(Session current)
    {
        if (sessionFile is null) return;
        if (!OperatingSystem.IsWindows())
            throw new LicenseError("SESSION_STORAGE_UNSUPPORTED");

        var payload = new JsonObject
        {
            ["v"] = SessionSchemaVersion,
            ["apiHost"] = apiHost,
            ["productCode"] = product,
            ["deviceFingerprint"] = device,
            ["installationId"] = installation,
            ["accountId"] = account,
            ["domain"] = domain,
            ["id"] = current.Id,
            ["licenseId"] = current.LicenseId,
            ["activationToken"] = current.Access,
            ["refreshToken"] = current.Refresh
        };
        if (current.Offline is not null)
        {
            payload["offline"] = new JsonObject
            {
                ["token"] = current.Offline.Token,
                ["lastSeen"] = current.Offline.LastSeen,
                ["key"] = new JsonObject
                {
                    ["keyId"] = current.Offline.Key.KeyId,
                    ["status"] = current.Offline.Key.Status,
                    ["publicKeyPem"] = current.Offline.Key.PublicKeyPem
                }
            };
        }

        var plainBytes = Encoding.UTF8.GetBytes(payload.ToJsonString());
        byte[] protectedBytes;
        try
        {
            protectedBytes = DpapiProtect(plainBytes, DpapiEntropy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }

        var dir = Path.GetDirectoryName(sessionFile)!;
        var tempPath = Path.Combine(dir, $".{Path.GetFileName(sessionFile)}.{Guid.NewGuid():N}.tmp");
        try
        {
            Directory.CreateDirectory(dir);
            if (File.Exists(sessionFile) && File.GetAttributes(sessionFile).HasFlag(FileAttributes.ReparsePoint))
                throw new LicenseError("INVALID_SESSION_PATH");

            using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(protectedBytes, 0, protectedBytes.Length);
                fs.Flush(flushToDisk: true);
            }
            File.Move(tempPath, sessionFile, overwrite: true);
        }
        catch (LicenseError)
        {
            TryCleanupTemp(tempPath);
            throw;
        }
        catch (Exception)
        {
            TryCleanupTemp(tempPath);
            throw new LicenseError("SESSION_SAVE_FAILED");
        }
    }

    private static void TryCleanupTemp(string tempPath)
    {
        try { if (File.Exists(tempPath)) File.Delete(tempPath); }
        catch { /* Best-effort cleanup of temp file. */ }
    }

    private Session ReadSessionFromFile()
    {
        if (sessionFile is null)
            throw new LicenseError("SESSION_FILE_NOT_CONFIGURED");
        if (!OperatingSystem.IsWindows())
            throw new LicenseError("SESSION_STORAGE_UNSUPPORTED");
        if (!File.Exists(sessionFile))
            throw new LicenseError("SESSION_NOT_FOUND");
        if (File.GetAttributes(sessionFile).HasFlag(FileAttributes.ReparsePoint))
            throw new LicenseError("INVALID_SESSION_PATH");

        byte[] encrypted;
        try
        {
            var info = new FileInfo(sessionFile);
            if (info.Length <= 0 || info.Length > MaxSessionBytes)
                throw new LicenseError("SESSION_CORRUPTED");
            encrypted = File.ReadAllBytes(sessionFile);
        }
        catch (LicenseError) { throw; }
        catch (Exception) { throw new LicenseError("SESSION_CORRUPTED"); }

        var plainBytes = DpapiUnprotect(encrypted, DpapiEntropy);
        try
        {
            try
            {
                var obj = JsonNode.Parse(plainBytes) as JsonObject;
                if (obj is null || obj["v"]?.GetValue<int>() != SessionSchemaVersion)
                    throw new LicenseError("SESSION_CORRUPTED");
                if (obj.ContainsKey("licenseKey"))
                    throw new LicenseError("SESSION_CORRUPTED");

                var storedHost = OptionalString(obj, "apiHost");
                var storedProduct = OptionalString(obj, "productCode");
                var storedDevice = OptionalString(obj, "deviceFingerprint");
                var storedInstallation = OptionalString(obj, "installationId");
                var storedAccount = OptionalString(obj, "accountId");
                var storedDomain = OptionalString(obj, "domain");

                if (!string.Equals(storedHost, apiHost, StringComparison.Ordinal)
                    || !string.Equals(storedProduct, product, StringComparison.Ordinal)
                    || !string.Equals(storedDevice, device, StringComparison.Ordinal)
                    || !string.Equals(storedInstallation, installation, StringComparison.Ordinal)
                    || !string.Equals(storedAccount, account, StringComparison.Ordinal)
                    || !string.Equals(storedDomain, domain, StringComparison.Ordinal))
                {
                    throw new LicenseError("SESSION_BINDING_MISMATCH");
                }

                var id = OptionalString(obj, "id");
                var licenseId = OptionalString(obj, "licenseId");
                var access = OptionalString(obj, "activationToken");
                var refresh = OptionalString(obj, "refreshToken");
                if (string.IsNullOrWhiteSpace(id) || string.IsNullOrWhiteSpace(licenseId)
                    || string.IsNullOrWhiteSpace(access) || string.IsNullOrWhiteSpace(refresh))
                {
                    throw new LicenseError("SESSION_CORRUPTED");
                }

                OfflineCache? offline = null;
                if (obj.TryGetPropertyValue("offline", out var offNode) && offNode is not null)
                {
                    if (offNode is not JsonObject offObj
                        || offObj["key"] is not JsonObject keyObj
                        || !TryGetWholeInt64(offObj["lastSeen"], out var lastSeen)
                        || lastSeen <= 0)
                    {
                        throw new LicenseError("SESSION_CORRUPTED");
                    }
                    var tok = OptionalString(offObj, "token");
                    var kid = OptionalString(keyObj, "keyId");
                    var kStatus = OptionalString(keyObj, "status");
                    var pem = OptionalString(keyObj, "publicKeyPem");
                    if (string.IsNullOrWhiteSpace(tok) || string.IsNullOrWhiteSpace(kid)
                        || string.IsNullOrWhiteSpace(kStatus) || string.IsNullOrWhiteSpace(pem))
                    {
                        throw new LicenseError("SESSION_CORRUPTED");
                    }
                    offline = new OfflineCache(tok, new CachedOfflineKey(kid, kStatus, pem), lastSeen);
                }

                return new Session(id, licenseId, access, refresh, offline);
            }
            catch (LicenseError) { throw; }
            catch { throw new LicenseError("SESSION_CORRUPTED"); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    private async Task<Session> AttachOfflineCacheAsync(Session target, JsonNode? offlineTokenNode)
    {
        var cleared = target with { Offline = null };
        if (sessionFile is null) return cleared;

        var rawToken = offlineTokenNode is JsonObject offObj
            && offObj["token"] is JsonValue tokVal
            && tokVal.TryGetValue<string>(out var tokStr)
            && !string.IsNullOrWhiteSpace(tokStr)
            ? tokStr.Trim()
            : null;
        if (rawToken is null) return cleared;

        try
        {
            var parts = rawToken.Split('.');
            if (parts.Length != 3) return cleared;
            var header = JsonNode.Parse(StrictBase64UrlDecode(parts[0])) as JsonObject;
            var kid = header is not null ? OptionalString(header, "kid") : null;
            if (string.IsNullOrWhiteSpace(kid)) return cleared;

            using var req = new HttpRequestMessage(HttpMethod.Get, publicKeysUri);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            using var res = await http.SendAsync(req, cts.Token);
            if (!res.IsSuccessStatusCode) return cleared;

            var json = await res.Content.ReadFromJsonAsync<JsonNode>(cts.Token);
            if (json?["success"]?.GetValue<bool>() != true || json["data"]?["keys"] is not JsonArray keys)
                return cleared;

            CachedOfflineKey? matchedKey = null;
            foreach (var item in keys)
            {
                if (item is not JsonObject kObj) continue;
                var kId = OptionalString(kObj, "keyId");
                var kStatus = OptionalString(kObj, "status");
                var kPem = OptionalString(kObj, "publicKeyPem");
                if (string.Equals(kId, kid, StringComparison.Ordinal)
                    && (kStatus == "ACTIVE" || kStatus == "VERIFY_ONLY")
                    && !string.IsNullOrWhiteSpace(kPem))
                {
                    matchedKey = new CachedOfflineKey(kId!, kStatus!, kPem!);
                    break;
                }
            }
            if (matchedKey is null) return cleared;

            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var candidate = cleared with { Offline = new OfflineCache(rawToken, matchedKey, now) };
            VerifyOfflineClaims(candidate, product, device, now);
            return candidate;
        }
        catch
        {
            return cleared;
        }
    }

    private JsonNode FallbackOffline(Session previous)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var verified = VerifyOfflineClaims(previous, product, device, now);
        var updatedOffline = previous.Offline! with { LastSeen = Math.Max(now, previous.Offline!.LastSeen) };
        var updatedSession = previous with { Offline = updatedOffline };
        SaveSessionAtomically(updatedSession);
        session = updatedSession;
        OfflineEntitlements = verified.Entitlements.DeepClone().AsObject();

        return new JsonObject
        {
            ["offline"] = true,
            ["offlineValidUntil"] = verified.OfflineValidUntil,
            ["entitlements"] = verified.Entitlements.DeepClone(),
            ["inGracePeriod"] = verified.InGracePeriod,
            ["license"] = new JsonObject
            {
                ["licenseId"] = verified.LicenseId,
                ["productCode"] = product,
                ["status"] = verified.LicenseStatus
            }
        };
    }

    private void InvalidateOfflineCache(Session? target, string op)
    {
        if (target?.Offline is null || op == "refresh") return;
        var stripped = target with { Offline = null };
        if (session is not null) session = stripped;
        SaveSessionAtomically(stripped);
    }

    private async Task<JsonNode> Send(string op, string? key = null, bool allowOffline = false)
    {
        var previous = session;
        if (op != "activate" && previous is null) throw new LicenseError("ACTIVATION_REQUIRED");
        if (op == "features" && OfflineEntitlements is not null) throw new LicenseError("ONLINE_REQUIRED");
        if (op is "activate" or "refresh")
        {
            session = null;
            OfflineEntitlements = null;
        }
        // Delete persisted session BEFORE sending refresh so a timeout can never replay the old refresh token.
        if (op == "refresh") DeleteSessionFile();

        using var request = new HttpRequestMessage(op == "features" ? HttpMethod.Get : HttpMethod.Post, new Uri(baseUri, op));
        if (op != "activate" && op != "refresh")
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", previous!.Access);
        if (op != "features")
        {
            var body = binding.DeepClone();
            body["nonce"] = Guid.NewGuid().ToString();
            body["clientTimestamp"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ");
            if (op == "activate")
            {
                if (string.IsNullOrWhiteSpace(key)) throw new LicenseError("MISSING_LICENSE_KEY");
                body["productCode"] = product;
                body["licenseKey"] = key.Trim();
            }
            if (op == "refresh") body["refreshToken"] = previous!.Refresh;
            request.Content = JsonContent.Create(op == "deactivate" ? new JsonObject() : body);
        }

        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request);
        }
        catch (Exception ex) when (allowOffline && op == "validate" && IsConnectivityOrTimeoutError(ex))
        {
            return FallbackOffline(previous!);
        }

        using (response)
        {
            JsonNode? envelope = null;
            try { envelope = await response.Content.ReadFromJsonAsync<JsonNode>(); }
            catch { /* Non-JSON error body handled below. */ }

            if (!response.IsSuccessStatusCode || envelope?["success"]?.GetValue<bool>() != true)
            {
                OfflineEntitlements = null;
                var error = envelope?["error"];
                var code = ((error?["details"] as JsonObject)?["reasonCode"] ?? error?["code"]) is JsonValue cv
                    && cv.TryGetValue<string>(out var cs) && !string.IsNullOrWhiteSpace(cs)
                    ? cs
                    : "REQUEST_FAILED";
                if (TerminalClearReasons.Contains(code))
                {
                    session = null;
                    DeleteSessionFile();
                }
                else
                {
                    // Any HTTP error or non-success response invalidates cached offline state on disk.
                    InvalidateOfflineCache(previous, op);
                }
                throw new LicenseError(code, (int)response.StatusCode);
            }

            var data = envelope["data"] ?? throw new LicenseError("INVALID_RESPONSE");
            if (op != "deactivate" && Field(data["license"], "productCode") != product)
            {
                InvalidateOfflineCache(previous, op);
                throw new LicenseError("PRODUCT_MISMATCH");
            }

            if (op == "features")
            {
                if (Field(data["license"], "licenseId") != previous!.LicenseId || data["entitlements"] is not JsonArray list)
                    throw new LicenseError("INVALID_RESPONSE");
                OfflineEntitlements = null;
                return list.DeepClone();
            }

            var flag = op switch { "activate" => "activated", "validate" => "valid", "refresh" => "refreshed", _ => "deactivated" };
            var activation = data["activation"];
            var id = Field(activation, "id");
            var license = Field(activation, "licenseId");
            if (data[flag]?.GetValue<bool>() != true || Field(activation, "productCode") != product
                || (op != "activate" && (previous!.Id != id || previous.LicenseId != license)))
                throw new LicenseError("INVALID_RESPONSE");

            if (op == "deactivate")
            {
                session = null;
                OfflineEntitlements = null;
                DeleteSessionFile();
                return new JsonObject { ["deactivated"] = true };
            }

            if (Field(data["license"], "licenseId") != license) throw new LicenseError("LICENSE_MISMATCH");

            OfflineEntitlements = null;
            if (op == "validate")
            {
                var next = await AttachOfflineCacheAsync(previous!, data["offlineToken"]);
                if (sessionFile is not null && (previous!.Offline is not null || next.Offline is not null))
                    SaveSessionAtomically(next);
                session = next;
            }
            else
            {
                var baseNext = new Session(id, license, Field(data, "activationToken"), Field(data, "refreshToken"));
                var next = await AttachOfflineCacheAsync(baseNext, data["offlineToken"]);
                SaveSessionAtomically(next);
                session = next;
            }

            return new JsonObject
            {
                ["license"] = data["license"]!.DeepClone(),
                ["inGracePeriod"] = data["inGracePeriod"]?.GetValue<bool>() ?? false
            };
        }
    }

    private async Task<JsonNode> ValidateWithSingleRefreshAsync(bool allowOffline)
    {
        try { return await Send("validate", allowOffline: allowOffline); }
        catch (LicenseError e) when (e.Status == 401)
        {
            await Send("refresh", allowOffline: false);
            return await Send("validate", allowOffline: false);
        }
    }

    private async Task<JsonNode> Run(string op, string? key = null)
    {
        EnsureNotDisposed();
        await gate.WaitAsync();
        try
        {
            EnsureNotDisposed();
            return op == "validate"
                ? await ValidateWithSingleRefreshAsync(allowOffline: false)
                : await Send(op, key, allowOffline: false);
        }
        finally { gate.Release(); }
    }

    /// <summary>
    /// Restores a DPAPI-protected session from <c>sessionFile</c> and validates it online
    /// (attempting at most one refresh on HTTP 401). When <paramref name="allowOffline"/> is true,
    /// falls back to verified Ed25519 offline claims strictly on connectivity loss or timeout
    /// during the initial validation attempt. Never activates automatically on failure.
    /// </summary>
    public async Task<JsonNode> RestoreAsync(bool allowOffline = false)
    {
        EnsureNotDisposed();
        await gate.WaitAsync();
        try
        {
            EnsureNotDisposed();
            OfflineEntitlements = null;
            session = null;
            session = ReadSessionFromFile();
            try
            {
                return await ValidateWithSingleRefreshAsync(allowOffline);
            }
            catch
            {
                // Fail-closed: never leave an unverified restored session in memory.
                session = null;
                OfflineEntitlements = null;
                throw;
            }
        }
        finally { gate.Release(); }
    }

    public Task<JsonNode> ActivateAsync(string key) => Run("activate", key);
    public Task<JsonNode> ValidateAsync() => Run("validate");
    public Task<JsonNode> RefreshAsync() => Run("refresh");
    public Task<JsonNode> FeaturesAsync() => Run("features");
    public Task<JsonNode> DeactivateAsync() => Run("deactivate");

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        session = null;
        OfflineEntitlements = null;
        lockStream?.Dispose();
        gate.Dispose();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string? szDataDescr,
        ref DataBlob pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        int dwFlags,
        out DataBlob pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DataBlob pDataIn,
        IntPtr ppszDataDescr,
        ref DataBlob pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        int dwFlags,
        out DataBlob pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private static byte[] DpapiProtect(byte[] plaintext, byte[] entropy)
    {
        if (!OperatingSystem.IsWindows())
            throw new LicenseError("SESSION_STORAGE_UNSUPPORTED");

        var inHandle = GCHandle.Alloc(plaintext, GCHandleType.Pinned);
        var entropyHandle = GCHandle.Alloc(entropy, GCHandleType.Pinned);
        var outBlob = default(DataBlob);
        try
        {
            var inBlob = new DataBlob { cbData = plaintext.Length, pbData = inHandle.AddrOfPinnedObject() };
            var entBlob = new DataBlob { cbData = entropy.Length, pbData = entropyHandle.AddrOfPinnedObject() };
            if (!CryptProtectData(ref inBlob, null, ref entBlob, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out outBlob)
                || outBlob.pbData == IntPtr.Zero || outBlob.cbData <= 0)
            {
                throw new LicenseError("SESSION_PROTECT_FAILED");
            }

            var output = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, output, 0, outBlob.cbData);
            return output;
        }
        finally
        {
            if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
            if (entropyHandle.IsAllocated) entropyHandle.Free();
            if (inHandle.IsAllocated) inHandle.Free();
        }
    }

    private static byte[] DpapiUnprotect(byte[] ciphertext, byte[] entropy)
    {
        if (!OperatingSystem.IsWindows())
            throw new LicenseError("SESSION_STORAGE_UNSUPPORTED");

        var inHandle = GCHandle.Alloc(ciphertext, GCHandleType.Pinned);
        var entropyHandle = GCHandle.Alloc(entropy, GCHandleType.Pinned);
        var outBlob = default(DataBlob);
        try
        {
            var inBlob = new DataBlob { cbData = ciphertext.Length, pbData = inHandle.AddrOfPinnedObject() };
            var entBlob = new DataBlob { cbData = entropy.Length, pbData = entropyHandle.AddrOfPinnedObject() };
            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, ref entBlob, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out outBlob)
                || outBlob.pbData == IntPtr.Zero || outBlob.cbData <= 0)
            {
                throw new LicenseError("SESSION_CORRUPTED");
            }

            var output = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, output, 0, outBlob.cbData);
            return output;
        }
        finally
        {
            if (outBlob.pbData != IntPtr.Zero)
            {
                for (var i = 0; i < outBlob.cbData; i++) Marshal.WriteByte(outBlob.pbData, i, 0);
                LocalFree(outBlob.pbData);
            }
            if (entropyHandle.IsAllocated) entropyHandle.Free();
            if (inHandle.IsAllocated) inHandle.Free();
        }
    }
}
