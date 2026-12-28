// Domains with umlauts. People type müller.de, but DNS and maddy.conf need the
// form xn--mller-kva.de.

// toAscii converts the domain of "müller.de", "info@müller.de" or
// "*.müller.de". The part before the @ stays as it is. The browser knows all
// the rules for this; what it refuses is returned unchanged, so that the
// server can report it.
function toAscii(text) {
  const at = text.lastIndexOf('@') + 1, domain = text.slice(at);
  if (!/[^ -~]/.test(domain) || /[\s/\\?#:%[\]]/.test(domain)) return text;
  try { return text.slice(0, at) + new URL('http://' + domain).hostname; } catch { return text; }
}

// addrList splits a list of addresses or domains and converts each of them.
const addrList = (text) => splitList(text).map((x) => toAscii(x));

// idn makes a field show the converted form as soon as the user leaves it. It
// works for single values and for lists.
function idn(el) {
  el.addEventListener('change', () => {
    const v = el.value.replace(/[^\s,;]+/g, (x) => toAscii(x));
    if (v === el.value) return;
    el.value = v;
    el.dispatchEvent(new Event('input')); // for whatever follows the field
  });
  return el;
}
