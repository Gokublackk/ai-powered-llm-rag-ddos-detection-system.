import type { HTMLAttributes } from "react";
import { cn } from "../../lib/utils";

type BadgeProps = HTMLAttributes<HTMLSpanElement> & {
  tone?: "default" | "success" | "warning" | "danger" | "muted";
};

const tones = {
  default: "border-sky-300/20 bg-sky-300/[0.08] text-sky-200",
  success: "border-emerald-300/20 bg-emerald-300/[0.08] text-emerald-200",
  warning: "border-amber-300/20 bg-amber-300/[0.08] text-amber-200",
  danger: "border-rose-300/20 bg-rose-300/[0.08] text-rose-200",
  muted: "border-white/10 bg-white/[0.04] text-slate-400",
};

export function Badge({ className, tone = "default", ...props }: BadgeProps) {
  return (
    <span
      className={cn("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[10px] font-medium tracking-wide", tones[tone], className)}
      {...props}
    />
  );
}
