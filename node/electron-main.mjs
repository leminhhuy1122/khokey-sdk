// Import only from the Electron main process. Keep the client and credentials here.
// Inject a stable binding and a test key from a trusted local source.
import { KhoKey } from './khokey.mjs';

export function createLicenseGate(config, binding) {
  const client = new KhoKey(config, binding);
  return {
    async activateOnce(key) {
      if (client.hasSession) throw new Error('SESSION_EXISTS');
      await client.activate(key);
    },
    async canUseApp() {
      if (!client.hasSession) return false;
      try {
        await client.validate();
        return true;
      } catch {
        return false;
      }
    }
  };
}
