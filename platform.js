// Differences between the iPhone web app and the Chrome extension live here.
const ext = typeof chrome !== 'undefined' && !!chrome?.storage?.session;
export const isExtension = ext;

// "Session" storage holds the unlocked key while the vault is open.
// Extension: chrome.storage.session (memory only, shared by popup + vault page, wiped when Chrome quits).
// Web app: plain memory of this page.
const mem = {};
export const session = {
  async get(k) {
    if (ext) return (await chrome.storage.session.get(k))[k];
    return mem[k];
  },
  async set(k, v) {
    if (ext) return chrome.storage.session.set({ [k]: v });
    mem[k] = v;
  },
  async del(k) {
    if (ext) return chrome.storage.session.remove(k);
    delete mem[k];
  },
};

// Lets several open SafePass pages (popup + vault tab) notice each other's changes.
export const channel = typeof BroadcastChannel !== 'undefined' ? new BroadcastChannel('safepass') : null;
channel?.unref?.(); // only matters when the tests run in Node

// Ask the extension's background worker to wipe the clipboard later (popup can't do it itself).
export function scheduleClipboardClear(seconds) {
  if (!ext || !seconds) return false;
  try { chrome.runtime.sendMessage({ type: 'clear-clipboard', seconds }); return true; } catch { return false; }
}
