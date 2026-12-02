/** The parts of a keyboard event that the shortcut check reads. */
export interface ShortcutKey {
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
  code: string;
}

/** True for Ctrl+Space. Alt or Meta held with it makes it a different shortcut. */
export function isAskShortcut(event: ShortcutKey): boolean {
  return event.ctrlKey && event.code === "Space" && !event.altKey && !event.metaKey;
}
