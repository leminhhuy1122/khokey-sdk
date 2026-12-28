using System.Text.Json.Nodes;

string? Read(string key) => Environment.GetEnvironmentVariable("KHOKEY_" + key);
try
{
    var sessionFile = Read("SESSION_FILE");
    using var client = new KhoKey(
        JsonNode.Parse(File.ReadAllText("config.json"))!,
        Read("DEVICE_ID") ?? "",
        Read("INSTALLATION_ID") ?? "",
        Read("ACCOUNT_ID"),
        Read("DOMAIN"),
        string.IsNullOrEmpty(sessionFile) ? null : sessionFile);

    JsonNode result;
    if (client.HasSessionFile)
    {
        // When an existing session file is present, restore and validate online (401 refreshes once).
        // Opt-in KHOKEY_ALLOW_OFFLINE=1 permits verified Ed25519 offline fallback on connectivity loss/timeout only.
        // Never auto-activate if restore or validation fails.
        result = await client.RestoreAsync(allowOffline: Read("ALLOW_OFFLINE") == "1");
    }
    else
    {
        await client.ActivateAsync(Read("LICENSE_KEY") ?? throw new LicenseError("MISSING_LICENSE_KEY"));
        result = await client.ValidateAsync();
    }

    if (result["offline"]?.GetValue<bool>() == true)
    {
        Console.WriteLine("Offline until " + result["offlineValidUntil"]!.ToString());
        Console.WriteLine(client.OfflineEntitlements?.Count ?? 0);
    }
    else
    {
        Console.WriteLine(result["license"]!["status"]!.ToString());
        Console.WriteLine((await client.FeaturesAsync()).AsArray().Count);
    }
}
catch (Exception ex)
{
    Console.Error.WriteLine(ex is LicenseError ? ex.Message : "CHECK_FAILED");
    Environment.ExitCode = 1;
}
