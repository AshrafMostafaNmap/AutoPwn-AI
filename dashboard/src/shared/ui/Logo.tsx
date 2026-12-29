// Approved pixel-art AutoPwn logos (design/logo/lockup.svg & mark.svg, G71).
// Uses theme CSS tokens (`var(--tx)`, `var(--brand)`) so light and dark themes match automatically.

const LOCKUP_INK = "M0 0h2v1h-2zM13 0h2v1h-2zM0 1h1v1h-1zM14 1h1v1h-1zM0 2h1v1h-1zM14 2h1v1h-1zM0 3h1v1h-1zM14 3h1v1h-1zM0 4h1v1h-1zM14 4h1v1h-1zM19 4h3v1h-3zM24 4h2v1h-2zM27 4h2v1h-2zM30 4h6v1h-6zM38 4h3v1h-3zM0 5h1v1h-1zM14 5h1v1h-1zM18 5h2v1h-2zM21 5h2v1h-2zM24 5h2v1h-2zM27 5h2v1h-2zM32 5h2v1h-2zM37 5h2v1h-2zM40 5h2v1h-2zM0 6h1v1h-1zM14 6h1v1h-1zM18 6h5v1h-5zM24 6h2v1h-2zM27 6h2v1h-2zM32 6h2v1h-2zM37 6h2v1h-2zM40 6h2v1h-2zM0 7h1v1h-1zM14 7h1v1h-1zM18 7h2v1h-2zM21 7h2v1h-2zM24 7h2v1h-2zM27 7h2v1h-2zM32 7h2v1h-2zM37 7h2v1h-2zM40 7h2v1h-2zM0 8h1v1h-1zM14 8h1v1h-1zM18 8h2v1h-2zM21 8h2v1h-2zM25 8h3v1h-3zM32 8h2v1h-2zM38 8h3v1h-3zM0 9h1v1h-1zM14 9h1v1h-1zM0 10h1v1h-1zM14 10h1v1h-1zM0 11h1v1h-1zM14 11h1v1h-1zM0 12h2v1h-2zM13 12h2v1h-2z";
const LOCKUP_BRAND = "M4 2h1v1h-1zM10 2h1v1h-1zM5 3h1v1h-1zM9 3h1v1h-1zM6 4h3v1h-3zM43 4h4v1h-4zM49 4h2v1h-2zM54 4h2v1h-2zM57 4h2v1h-2zM61 4h2v1h-2zM3 5h1v1h-1zM5 5h5v1h-5zM11 5h1v1h-1zM43 5h2v1h-2zM46 5h2v1h-2zM49 5h2v1h-2zM52 5h1v1h-1zM54 5h2v1h-2zM57 5h3v1h-3zM61 5h2v1h-2zM4 6h3v1h-3zM8 6h3v1h-3zM43 6h4v1h-4zM49 6h2v1h-2zM52 6h1v1h-1zM54 6h2v1h-2zM57 6h6v1h-6zM3 7h4v1h-4zM8 7h4v1h-4zM43 7h2v1h-2zM49 7h7v1h-7zM57 7h2v1h-2zM60 7h3v1h-3zM4 8h3v1h-3zM8 8h3v1h-3zM43 8h2v1h-2zM50 8h2v1h-2zM53 8h2v1h-2zM57 8h2v1h-2zM61 8h2v1h-2zM3 9h1v1h-1zM5 9h2v1h-2zM8 9h2v1h-2zM11 9h1v1h-1zM5 10h5v1h-5z";

const MARK_INK = "M0 0h2v1h-2zM13 0h2v1h-2zM0 1h1v1h-1zM14 1h1v1h-1zM0 2h1v1h-1zM14 2h1v1h-1zM0 3h1v1h-1zM14 3h1v1h-1zM0 4h1v1h-1zM14 4h1v1h-1zM0 5h1v1h-1zM14 5h1v1h-1zM0 6h1v1h-1zM14 6h1v1h-1zM0 7h1v1h-1zM14 7h1v1h-1zM0 8h1v1h-1zM14 8h1v1h-1zM0 9h1v1h-1zM14 9h1v1h-1zM0 10h1v1h-1zM14 10h1v1h-1zM0 11h1v1h-1zM14 11h1v1h-1zM0 12h2v1h-2zM13 12h2v1h-2z";
const MARK_BRAND = "M4 2h1v1h-1zM10 2h1v1h-1zM5 3h1v1h-1zM9 3h1v1h-1zM6 4h3v1h-3zM3 5h1v1h-1zM5 5h5v1h-5zM11 5h1v1h-1zM4 6h3v1h-3zM8 6h3v1h-3zM3 7h4v1h-4zM8 7h4v1h-4zM4 8h3v1h-3zM8 8h3v1h-3zM3 9h1v1h-1zM5 9h2v1h-2zM8 9h2v1h-2zM11 9h1v1h-1zM5 10h5v1h-5z";

export function LogoLockup({ height = 26 }: { height?: number }) {
  const width = Math.round((height * 63) / 13);
  return (
    <svg viewBox="0 0 63 13" width={width} height={height} shapeRendering="crispEdges" role="img" aria-label="AutoPwn">
      <path d={LOCKUP_INK} fill="var(--tx)" />
      <path d={LOCKUP_BRAND} fill="var(--brand)" />
    </svg>
  );
}

export function LogoMark({ height = 44 }: { height?: number }) {
  const width = Math.round((height * 15) / 13);
  return (
    <svg viewBox="0 0 15 13" width={width} height={height} shapeRendering="crispEdges" role="img" aria-label="AutoPwn">
      <path d={MARK_INK} fill="var(--tx)" />
      <path d={MARK_BRAND} fill="var(--brand)" />
    </svg>
  );
}
