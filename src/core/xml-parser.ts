/**
 * Safe, zero-dependency, XXE-hardened XML parser tailored for EN 16931 / UN/CEFACT CII XML.
 *
 * Security properties:
 * - Explicitly prohibits DOCTYPE / ENTITY / DTD declarations (prevents XXE & Billion Laughs).
 * - Enforces bounded input size and element nesting depth.
 * - Strictly validates balanced start/end tags.
 */

export interface XmlElement {
  name: string;
  localName: string;
  attributes: Record<string, string>;
  children: XmlElement[];
  text: string;
}

export interface XmlParseOptions {
  maxBytes?: number;
  maxDepth?: number;
}

export class XmlParseError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'XmlParseError';
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

const DEFAULT_MAX_BYTES = 5 * 1024 * 1024; // 5 MiB
const DEFAULT_MAX_DEPTH = 64;

export function getLocalName(qName: string): string {
  const idx = qName.indexOf(':');
  return idx >= 0 ? qName.slice(idx + 1) : qName;
}

export function decodeXmlEntities(raw: string): string {
  return raw.replace(
    /&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g,
    (match, entity: string) => {
      switch (entity) {
        case 'amp':
          return '&';
        case 'lt':
          return '<';
        case 'gt':
          return '>';
        case 'quot':
          return '"';
        case 'apos':
          return "'";
        default: {
          if (entity.startsWith('#x') || entity.startsWith('#X')) {
            const cp = Number.parseInt(entity.slice(2), 16);
            return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff
              ? String.fromCodePoint(cp)
              : match;
          }
          if (entity.startsWith('#')) {
            const cp = Number.parseInt(entity.slice(1), 10);
            return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff
              ? String.fromCodePoint(cp)
              : match;
          }
          return match;
        }
      }
    },
  );
}

function parseAttributes(attrSource: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const attrRe = /([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let match: RegExpExecArray | null;
  let lastMatchedEnd = 0;
  while ((match = attrRe.exec(attrSource)) !== null) {
    const gap = attrSource.slice(lastMatchedEnd, match.index);
    if (gap.trim().length > 0) {
      throw new XmlParseError(
        'XML_MALFORMED_ATTR',
        `Malformed attribute syntax near "${gap.trim()}".`,
      );
    }
    const key = match[1]!;
    const rawVal = match[2] ?? match[3] ?? '';
    attrs[key] = decodeXmlEntities(rawVal);
    lastMatchedEnd = attrRe.lastIndex;
  }
  const trailing = attrSource.slice(lastMatchedEnd).trim();
  if (trailing.length > 0) {
    throw new XmlParseError(
      'XML_MALFORMED_ATTR',
      `Unparsed trailing attribute text "${trailing}".`,
    );
  }
  return attrs;
}

export function parseXmlStrict(rawXml: string, options: XmlParseOptions = {}): XmlElement {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;

  if (typeof rawXml !== 'string' || rawXml.trim().length === 0) {
    throw new XmlParseError('XML_EMPTY', 'XML input must be a non-empty string.');
  }

  const byteLen = Buffer.byteLength(rawXml, 'utf8');
  if (byteLen > maxBytes) {
    throw new XmlParseError(
      'XML_TOO_LARGE',
      `XML payload (${byteLen} bytes) exceeds maximum allowed limit (${maxBytes} bytes).`,
    );
  }

  // Strip UTF-8 BOM if present
  const xml = rawXml.charCodeAt(0) === 0xfeff ? rawXml.slice(1) : rawXml;

  // Reject DOCTYPE / ENTITY / DTD declarations unconditionally (XXE / Billion Laughs protection)
  if (/<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b/i.test(xml)) {
    throw new XmlParseError(
      'XML_XXE_PROHIBITED',
      'XML DTD/DOCTYPE/ENTITY declarations are strictly prohibited for security (XXE prevention).',
    );
  }

  const stack: XmlElement[] = [];
  let root: XmlElement | null = null;
  let pos = 0;
  const len = xml.length;

  while (pos < len) {
    const lt = xml.indexOf('<', pos);
    if (lt === -1) {
      const trailingText = xml.slice(pos);
      if (stack.length > 0) {
        stack[stack.length - 1]!.text += decodeXmlEntities(trailingText);
      } else if (trailingText.trim().length > 0) {
        throw new XmlParseError('XML_TRAILING_TEXT', 'Unexpected non-whitespace text outside root element.');
      }
      break;
    }

    // Text node before '<'
    if (lt > pos) {
      const textChunk = xml.slice(pos, lt);
      if (stack.length > 0) {
        stack[stack.length - 1]!.text += decodeXmlEntities(textChunk);
      } else if (textChunk.trim().length > 0) {
        throw new XmlParseError('XML_LEADING_TEXT', 'Unexpected non-whitespace text outside root element.');
      }
    }

    // XML Comment <!-- ... -->
    if (xml.startsWith('<!--', lt)) {
      const endComment = xml.indexOf('-->', lt + 4);
      if (endComment === -1) {
        throw new XmlParseError('XML_UNCLOSED_COMMENT', 'Unclosed XML comment.');
      }
      pos = endComment + 3;
      continue;
    }

    // CDATA <![CDATA[ ... ]]>
    if (xml.startsWith('<![CDATA[', lt)) {
      const endCdata = xml.indexOf(']]>', lt + 9);
      if (endCdata === -1) {
        throw new XmlParseError('XML_UNCLOSED_CDATA', 'Unclosed CDATA section.');
      }
      if (stack.length === 0) {
        throw new XmlParseError('XML_CDATA_OUTSIDE_ROOT', 'CDATA section is not allowed outside root element.');
      }
      stack[stack.length - 1]!.text += xml.slice(lt + 9, endCdata);
      pos = endCdata + 3;
      continue;
    }

    // Processing instruction <? ... ?>
    if (xml.startsWith('<?', lt)) {
      const endPi = xml.indexOf('?>', lt + 2);
      if (endPi === -1) {
        throw new XmlParseError('XML_UNCLOSED_PI', 'Unclosed XML processing instruction.');
      }
      pos = endPi + 2;
      continue;
    }

    // Find end of tag '>' respecting quoted attribute strings
    let gt = -1;
    let quote: '"' | "'" | null = null;
    for (let i = lt + 1; i < len; i += 1) {
      const ch = xml[i]!;
      if (quote) {
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === '>') {
        gt = i;
        break;
      }
    }
    if (gt === -1) {
      throw new XmlParseError('XML_UNCLOSED_TAG', `Unclosed XML tag starting at offset ${lt}.`);
    }

    const inner = xml.slice(lt + 1, gt).trim();
    pos = gt + 1;

    if (inner.length === 0) {
      throw new XmlParseError('XML_EMPTY_TAG', `Empty XML tag "<>" at offset ${lt}.`);
    }

    // Closing tag </name>
    if (inner.startsWith('/')) {
      const closeName = inner.slice(1).trim();
      const top = stack.pop();
      if (!top) {
        throw new XmlParseError('XML_UNEXPECTED_CLOSE', `Unexpected closing tag "</${closeName}>".`);
      }
      if (top.name !== closeName) {
        throw new XmlParseError(
          'XML_MISMATCHED_TAG',
          `Mismatched closing tag "</${closeName}>" for open tag "<${top.name}>".`,
        );
      }
      top.text = top.text.trim();
      continue;
    }

    // Opening or self-closing tag
    const selfClosing = inner.endsWith('/');
    const tagBody = selfClosing ? inner.slice(0, -1).trim() : inner;
    const nameMatch = /^([A-Za-z_][\w:.-]*)(?:\s+([\s\S]*))?$/.exec(tagBody);
    if (!nameMatch) {
      throw new XmlParseError('XML_INVALID_TAG', `Invalid XML tag syntax "<${inner}>".`);
    }

    const name = nameMatch[1]!;
    const attrPart = nameMatch[2] ?? '';
    const attributes = attrPart.length > 0 ? parseAttributes(attrPart) : {};

    const element: XmlElement = {
      name,
      localName: getLocalName(name),
      attributes,
      children: [],
      text: '',
    };

    if (stack.length === 0) {
      if (root !== null) {
        throw new XmlParseError('XML_MULTIPLE_ROOTS', 'XML document must have exactly one root element.');
      }
      root = element;
    } else {
      if (stack.length >= maxDepth) {
        throw new XmlParseError(
          'XML_MAX_DEPTH',
          `XML nesting depth exceeds maximum allowed limit (${maxDepth}).`,
        );
      }
      stack[stack.length - 1]!.children.push(element);
    }

    if (!selfClosing) {
      stack.push(element);
    }
  }

  if (stack.length > 0) {
    const unclosed = stack[stack.length - 1]!.name;
    throw new XmlParseError('XML_UNCLOSED_ELEMENT', `Unclosed XML element "<${unclosed}>".`);
  }

  if (!root) {
    throw new XmlParseError('XML_NO_ROOT', 'XML document has no root element.');
  }

  return root;
}

export function findChild(parent: XmlElement | undefined, localName: string): XmlElement | undefined {
  if (!parent) return undefined;
  return parent.children.find((c) => c.localName === localName);
}

export function findChildren(parent: XmlElement | undefined, localName: string): XmlElement[] {
  if (!parent) return [];
  return parent.children.filter((c) => c.localName === localName);
}

export function findByPath(root: XmlElement | undefined, path: readonly string[]): XmlElement | undefined {
  let current = root;
  for (const seg of path) {
    current = findChild(current, seg);
    if (!current) return undefined;
  }
  return current;
}

export function textByPath(root: XmlElement | undefined, path: readonly string[]): string | undefined {
  const el = findByPath(root, path);
  if (!el) return undefined;
  const val = el.text.trim();
  return val.length > 0 ? val : undefined;
}
