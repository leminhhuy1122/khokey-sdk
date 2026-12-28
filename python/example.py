"""Minimal online & opt-in offline CLI example for the KHO KEY Python SDK.

Reads:
- config.json in the same directory:
  {
    "productCode": "YOUR_PRODUCT_CODE",
    "requireAccountId": false,
    "requireDomainMatch": false
  }
- Environment variables:
  - KHOKEY_DEVICE_ID (required, 6-256 chars)
  - KHOKEY_INSTALLATION_ID (optional)
  - KHOKEY_ACCOUNT_ID (required when requireAccountId is true)
  - KHOKEY_DOMAIN (required when requireDomainMatch is true)
  - KHOKEY_BASE_URL (optional, defaults to https://api.khokey.xyz/api/v1/licenses)
  - KHOKEY_SESSION_FILE (optional, MUST be an absolute path; enables Windows
    DPAPI CurrentUser encrypted session storage managed by a single process)
  - KHOKEY_ALLOW_OFFLINE (optional, set to "1" to opt into verified Ed25519
    offline fallback during restore on connectivity loss/timeout only)
- License key interactively via getpass when no saved session file exists.
  When KHOKEY_SESSION_FILE exists, restores and validates online (with at most
  one 401 refresh; optional verified offline fallback if KHOKEY_ALLOW_OFFLINE=1)
  and never auto-activates on failure.
"""

from __future__ import annotations

from dataclasses import dataclass
import getpass
import json
import os
from pathlib import Path
import sys
from typing import Callable, Mapping

try:
    from khokey import (
        DEFAULT_BASE_URL,
        BindingConfig,
        KhoKeyApiError,
        KhoKeyClient,
        KhoKeyConfigError,
        KhoKeyError,
        SessionStore,
        TransportCallable,
    )
except ImportError:
    from .khokey import (  # type: ignore[no-redef]
        DEFAULT_BASE_URL,
        BindingConfig,
        KhoKeyApiError,
        KhoKeyClient,
        KhoKeyConfigError,
        KhoKeyError,
        SessionStore,
        TransportCallable,
    )


@dataclass(frozen=True)
class ExampleConfig:
    product_code: str
    require_account_id: bool = False
    require_domain_match: bool = False


def load_config(config_path: Path | None = None) -> ExampleConfig:
    """Load and strictly validate config.json from the example directory."""
    path = config_path if config_path is not None else Path(__file__).resolve().parent / "config.json"
    if not path.is_file():
        raise KhoKeyConfigError(
            f"Missing config.json at {path}. Expected JSON: "
            '{"productCode": "...", "requireAccountId": false, "requireDomainMatch": false}'
        )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise KhoKeyConfigError(f"Unable to parse config.json: {exc}") from exc

    if not isinstance(raw, dict):
        raise KhoKeyConfigError("config.json must contain a JSON object.")

    product_code = raw.get("productCode")
    if not isinstance(product_code, str) or not product_code.strip():
        raise KhoKeyConfigError("config.json must specify a non-empty string 'productCode'.")

    require_account = raw.get("requireAccountId", False)
    if not isinstance(require_account, bool):
        raise KhoKeyConfigError("config.json field 'requireAccountId' must be a boolean.")

    require_domain = raw.get("requireDomainMatch", False)
    if not isinstance(require_domain, bool):
        raise KhoKeyConfigError("config.json field 'requireDomainMatch' must be a boolean.")

    return ExampleConfig(
        product_code=product_code.strip(),
        require_account_id=require_account,
        require_domain_match=require_domain,
    )


def build_client_from_env(
    *,
    config_path: Path | None = None,
    env: Mapping[str, str] | None = None,
    transport: TransportCallable | None = None,
    session_store: SessionStore | None = None,
) -> KhoKeyClient:
    """Construct a KhoKeyClient from config.json and environment variables."""
    cfg = load_config(config_path)
    source_env = os.environ if env is None else env

    device_id = source_env.get("KHOKEY_DEVICE_ID", "").strip()
    if not device_id:
        raise KhoKeyConfigError("Environment variable KHOKEY_DEVICE_ID is required.")

    installation_id = source_env.get("KHOKEY_INSTALLATION_ID", "").strip() or None
    account_id = source_env.get("KHOKEY_ACCOUNT_ID", "").strip() or None
    domain = source_env.get("KHOKEY_DOMAIN", "").strip() or None
    base_url = source_env.get("KHOKEY_BASE_URL", "").strip() or DEFAULT_BASE_URL
    session_file_env = source_env.get("KHOKEY_SESSION_FILE", "").strip() or None

    if session_file_env is not None and not Path(session_file_env).is_absolute():
        raise KhoKeyConfigError(
            "Environment variable KHOKEY_SESSION_FILE must be an absolute file path."
        )

    binding = BindingConfig(
        device_fingerprint=device_id,
        installation_id=installation_id,
        account_id=account_id,
        domain=domain,
        require_account_id=cfg.require_account_id,
        require_domain_match=cfg.require_domain_match,
    )
    if session_store is not None:
        return KhoKeyClient(
            product_code=cfg.product_code,
            binding=binding,
            base_url=base_url,
            transport=transport,
            session_store=session_store,
        )
    return KhoKeyClient(
        product_code=cfg.product_code,
        binding=binding,
        base_url=base_url,
        transport=transport,
        session_file=session_file_env,
    )


def main(
    *,
    config_path: Path | None = None,
    env: Mapping[str, str] | None = None,
    transport: TransportCallable | None = None,
    session_store: SessionStore | None = None,
    prompt_key: Callable[[str], str] = getpass.getpass,
    prompt_confirm: Callable[[str], str] = input,
) -> int:
    source_env = os.environ if env is None else env
    allow_offline = source_env.get("KHOKEY_ALLOW_OFFLINE", "").strip() == "1"

    try:
        client = build_client_from_env(
            config_path=config_path,
            env=source_env,
            transport=transport,
            session_store=session_store,
        )
    except KhoKeyError as exc:
        print(f"[Config Error] {exc}", file=sys.stderr)
        return 2

    try:
        restored_from_file = False
        if client.has_saved_session():
            restored_from_file = True
            restored = client.restore_session(auto_refresh=True, allow_offline=allow_offline)
            if restored is None or not client.is_authorized:
                print("[Restore Error] Không thể xác thực phiên đã lưu.", file=sys.stderr)
                return 1
            if client.offline_entitlements is not None:
                print(
                    f"[Restore Offline OK] activationId={restored.activation_id} "
                    f"valid={restored.valid} inGracePeriod={restored.in_grace_period} "
                    f"authorized={client.is_authorized}"
                )
                offline_map = client.offline_entitlements
                print(f"[Offline Entitlements] count={len(offline_map)}")
                for code, value in sorted(offline_map.items()):
                    print(f"  - {code}: {value!r}")
                return 0
            print(
                f"[Restore OK] activationId={restored.activation_id} "
                f"valid={restored.valid} inGracePeriod={restored.in_grace_period} "
                f"authorized={client.is_authorized}"
            )
        else:
            license_key = prompt_key("Nhập KHO KEY license key (ẩn khi gõ): ").strip()
            if not license_key:
                print("[Error] License key không được để trống.", file=sys.stderr)
                return 2

            act = client.activate(license_key)
            print(
                f"[Activate OK] activationId={act.activation_id} "
                f"product={act.license.get('productCode')} "
                f"status={act.license.get('status')} "
                f"maskedKey={act.license.get('maskedKey')}"
            )

            val = client.validate()
            print(
                f"[Validate OK] valid={val.valid} inGracePeriod={val.in_grace_period} "
                f"authorized={client.is_authorized}"
            )

        feats = client.features()
        print(f"[Features OK] count={len(feats.entitlements)}")
        for code, ent in sorted(feats.entitlements.items()):
            quota_str = (
                f"quota(limit={ent.quota.limit}, used={ent.quota.used}, remaining={ent.quota.remaining})"
                if ent.quota is not None
                else "quota=none"
            )
            print(f"  - {code} ({ent.value_type}): {ent.effective_value!r} | {quota_str}")

        if not restored_from_file:
            ref = client.refresh()
            print(
                f"[Refresh OK] refreshed={ref.refreshed} activationId={ref.activation_id} "
                f"inGracePeriod={ref.in_grace_period}"
            )

        confirm = prompt_confirm("Bạn có muốn hủy kích hoạt thiết bị này không? (y/N): ").strip().lower()
        if confirm == "y":
            deact = client.deactivate(reason="Example CLI deactivate")
            print(f"[Deactivate OK] deactivated={deact.deactivated}")
        else:
            if client.session_store is not None:
                print("[Skip] Giữ nguyên kích hoạt và tệp phiên DPAPI đã mã hóa.")
            else:
                print("[Skip] Giữ nguyên kích hoạt trong phiên bộ nhớ (không lưu token ra đĩa).")
        return 0
    except KhoKeyApiError as exc:
        detail = f"code={exc.code}"
        if exc.reason_code:
            detail += f" reason={exc.reason_code}"
        if exc.retry_after is not None:
            detail += f" retryAfter={exc.retry_after}s"
        print(f"[API Error] HTTP {exc.status_code} {detail}: {exc.message}", file=sys.stderr)
        return 1
    except KhoKeyError as exc:
        print(f"[SDK Error] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
