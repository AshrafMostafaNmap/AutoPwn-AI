// Shared Web Animations API ghost-exit helper (from design.zip). All motion honors reduced-motion.

import { useLayoutEffect, useRef, type RefObject } from "react";

export function reducedMotion(): boolean {
  return typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function stripIds(node: HTMLElement): void {
  if (node.id) node.removeAttribute("id");
  node.querySelectorAll("[id]").forEach((child) => child.removeAttribute("id"));
}

export function useExit(
  open: boolean,
  ref: RefObject<HTMLElement | null>,
  to: Keyframe = { opacity: 0, scale: 0.97 },
): void {
  const toRef = useRef(to);
  useLayoutEffect(() => {
    toRef.current = to;
  });
  useLayoutEffect(() => {
    const el = open ? ref.current : null;
    if (!el) return;
    const parent = el.parentNode;
    return () => {
      if (reducedMotion() || !parent || !parent.isConnected || typeof el.animate !== "function") return;
      const ghost = el.cloneNode(true) as HTMLElement;
      stripIds(ghost);
      ghost.setAttribute("inert", "");
      ghost.setAttribute("aria-hidden", "true");
      ghost.removeAttribute("role");
      ghost.classList.add("leaving");
      parent.appendChild(ghost);
      const anim = ghost.animate([{ opacity: 1 }, toRef.current], { duration: 150, easing: "ease-out", fill: "forwards" });
      anim.onfinish = () => ghost.remove();
    };
  }, [open, ref]);
}
