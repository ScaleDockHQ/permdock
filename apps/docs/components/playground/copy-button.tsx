"use client";

import type { ReactNode } from "react";

import { CheckIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { Button } from "@permdock/ui/components/button";

/** Copies `value()` and says so for two seconds. */
export function CopyButton({
  value,
  label,
  icon,
}: {
  readonly value: () => string;
  readonly label: string;
  readonly icon: ReactNode;
}) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(
    () => () => {
      if (timer.current) {
        clearTimeout(timer.current);
      }
    },
    [],
  );
  async function copy() {
    try {
      await navigator.clipboard.writeText(value());
      setCopied(true);
      if (timer.current) {
        clearTimeout(timer.current);
      }
      timer.current = setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard is unavailable outside a secure context.
    }
  }
  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      onClick={() => {
        void copy();
      }}
    >
      {copied ? <CheckIcon aria-hidden="true" /> : icon}
      <span aria-live="polite">{copied ? "Copied" : label}</span>
    </Button>
  );
}
