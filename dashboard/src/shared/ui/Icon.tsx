// Shell SVG icon component and shell-only paths (keeps entry chunk lean).
// Non-shell paths live in ./icons.ts for lazy route chunks.

export function Icon({ path, size = 18 }: { path: string; size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.5}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      style={{ flex: "none" }}
    >
      <path d={path} />
    </svg>
  );
}

export const PATHS = {
  menu: "M4 6h16M4 12h16M4 18h16",
  plus: "M12 5v14M5 12h14",
  down: "M6 9l6 6 6-6",
  right: "M9 6l6 6-6 6",
  sidebar: "M4 5h16v14H4zM9 5v14",
  pencil: "M4 20h4l10.5-10.5a2.1 2.1 0 00-3-3L5 17v3z",
} as const;
