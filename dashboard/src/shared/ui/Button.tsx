import type { ButtonHTMLAttributes } from "react";

import { Icon } from "./Icon";

type Variant = "default" | "p" | "g" | "danger";

export function Button({
  variant = "default",
  type = "button",
  children,
  className = "",
  ...rest
}: { variant?: Variant } & ButtonHTMLAttributes<HTMLButtonElement>) {
  const v = variant === "default" ? "" : ` ${variant}`;
  return (
    <button type={type} className={`btn${v} ${className}`.trim()} {...rest}>
      {children}
    </button>
  );
}

export function IconButton({
  path,
  label,
  on = false,
  type = "button",
  className = "",
  ...rest
}: { path: string; label: string; on?: boolean } & ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button type={type} className={`ib${on ? " on" : ""} ${className}`.trim()} aria-label={label} {...rest}>
      <Icon path={path} />
    </button>
  );
}
