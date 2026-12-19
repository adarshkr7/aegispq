const TURNS_PER_BYTE = 1 / 64;

/**
 * Draws a banknote-style rosette whose line is displaced by every byte of a signature. A 64-byte
 * Ed25519 signature makes one turn; a 3,309-byte ML-DSA-65 signature makes more than fifty.
 */
export function drawSeal(canvas: HTMLCanvasElement, bytes: Uint8Array, color: string): void {
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const size = canvas.width;
  const center = size / 2;
  const turns = Math.max(1, bytes.length * TURNS_PER_BYTE);

  ctx.clearRect(0, 0, size, size);
  if (bytes.length === 0) return;
  ctx.strokeStyle = color;
  ctx.lineWidth = turns > 4 ? 0.8 : 2;
  ctx.lineJoin = 'round';
  ctx.beginPath();
  for (let i = 0; i <= bytes.length; i++) {
    const progress = i / bytes.length;
    const byte = bytes[i % bytes.length] ?? 0;
    const angle = progress * turns * 2 * Math.PI;
    const ring = turns > 4 ? 0.22 + 0.6 * progress : 0.7;
    const petals = 0.1 * Math.sin(angle * 9 + progress * Math.PI * 6);
    const jitter = (byte / 255 - 0.5) * 0.12;
    const radius = center * (ring + petals + jitter);
    const x = center + radius * Math.cos(angle);
    const y = center + radius * Math.sin(angle);
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  }
  ctx.stroke();
}
