import { useEffect, useState } from "react";
import QRCode from "qrcode";

/**
 * Renders a QR code locally in the browser. The value (an MFA secret) never leaves
 * the page: no third-party QR service is called.
 */
export function QrCode({ value, label }: { value: string; label: string }) {
  const [svg, setSvg] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    QRCode.toString(value, { type: "svg", errorCorrectionLevel: "M", margin: 2, color: { dark: "#000000", light: "#ffffff" } })
      .then((s) => { if (!cancelled) setSvg(s); })
      .catch(() => { if (!cancelled) setSvg(null); });
    return () => { cancelled = true; };
  }, [value]);
  if (!svg) return null;
  return (
    <div
      role="img"
      aria-label={label}
      className="h-48 w-48 rounded-md bg-white p-1"
      // The SVG is generated locally by the qrcode library from a string, not from user HTML.
      dangerouslySetInnerHTML={{ __html: svg }}
    />
  );
}
