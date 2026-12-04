// Turn untrusted bytes into short, printable ASCII.
//
// Every byte outside 0x20-0x7e becomes \xNN and a backslash becomes \\, so the
// result can never carry control characters, terminal escapes, newlines or
// non-ASCII lookalikes into a log line, a JSON frame or a Discord message.
// The result is cut at `max` characters without splitting an escape.

export function clean(input, max) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input ?? ''), 'utf8');
  let out = '';
  for (const b of buf) {
    let piece;
    if (b === 0x5c) piece = '\\\\';
    else if (b >= 0x20 && b < 0x7f) piece = String.fromCharCode(b);
    else piece = '\\x' + b.toString(16).padStart(2, '0');
    if (out.length + piece.length > max) break;
    out += piece;
  }
  return out;
}

export const PRINTABLE = /^[\x20-\x7e]*$/;
