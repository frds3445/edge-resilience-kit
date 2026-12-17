// Zero-dependency Protocol Buffers binary wire codec (Base-128 varint and length-delimited submessages).

export interface WireFieldNumberValue {
  fieldNumber: number;
  value: number;
}

export interface WireFieldBytesValue {
  fieldNumber: number;
  payload: Uint8Array;
}

export interface WireFieldStringValue {
  fieldNumber: number;
  text: string;
}

export interface DecodedWireField {
  fieldNumber: number;
  wireType: 0 | 2;
  varintValue?: number;
  bytesValue?: Uint8Array;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const MAX_VARINT_SHIFT = 35;

export function decodeBase64Url(input: string): Uint8Array {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const mod = normalized.length % 4;
  if (mod === 1) {
    throw new Error("Invalid Base64URL character length.");
  }
  const padded = mod === 0 ? normalized : normalized + "=".repeat(4 - mod);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export class ProtoWireWriter {
  private readonly bytes: number[] = [];

  public writeVarint(raw: number): this {
    let remaining = raw >>> 0;
    while (remaining > 0x7f) {
      this.bytes.push((remaining & 0x7f) | 0x80);
      remaining >>>= 7;
    }
    this.bytes.push(remaining & 0x7f);
    return this;
  }

  public writeVarintField(input: WireFieldNumberValue): this {
    this.writeVarint((input.fieldNumber << 3) | 0);
    return this.writeVarint(input.value);
  }

  public writeBytesField(input: WireFieldBytesValue): this {
    this.writeVarint((input.fieldNumber << 3) | 2);
    this.writeVarint(input.payload.length);
    for (const byte of input.payload) {
      this.bytes.push(byte);
    }
    return this;
  }

  public writeStringField(input: WireFieldStringValue): this {
    const utf8 = textEncoder.encode(input.text);
    return this.writeBytesField({ fieldNumber: input.fieldNumber, payload: utf8 });
  }

  public toUint8Array(): Uint8Array {
    return new Uint8Array(this.bytes);
  }

  public toBase64Url(): string {
    return encodeBase64Url(this.toUint8Array());
  }
}

function readVarintAt(
  buffer: Uint8Array,
  startOffset: number,
): { value: number; nextOffset: number } {
  let result = 0;
  let shift = 0;
  let offset = startOffset;

  while (offset < buffer.length) {
    if (shift >= MAX_VARINT_SHIFT) {
      throw new RangeError("Varint encoding exceeds 32-bit wire ceiling.");
    }
    const byte = buffer[offset];
    offset += 1;
    result = (result + (byte & 0x7f) * 2 ** shift) >>> 0;
    if ((byte & 0x80) === 0) {
      return { value: result, nextOffset: offset };
    }
    shift += 7;
  }
  throw new Error("Truncated varint in Protocol Buffer stream.");
}

function readNextWireField(
  buffer: Uint8Array,
  offset: number,
): { field: DecodedWireField; nextOffset: number } {
  const tag = readVarintAt(buffer, offset);
  const fieldNumber = tag.value >>> 3;
  if (fieldNumber === 0) {
    throw new Error("Protocol Buffer wire field number 0 is reserved.");
  }
  const wireType = tag.value & 0x07;

  if (wireType === 0) {
    const num = readVarintAt(buffer, tag.nextOffset);
    return {
      field: { fieldNumber, wireType: 0, varintValue: num.value },
      nextOffset: num.nextOffset,
    };
  }
  if (wireType === 2) {
    const len = readVarintAt(buffer, tag.nextOffset);
    const end = len.nextOffset + len.value;
    if (end > buffer.length) {
      throw new Error("Truncated length-delimited payload in Protocol Buffer stream.");
    }
    return {
      field: { fieldNumber, wireType: 2, bytesValue: buffer.subarray(len.nextOffset, end) },
      nextOffset: end,
    };
  }
  throw new Error(`Unsupported wire type ${wireType} at offset ${offset}.`);
}

export function decodeWireFields(buffer: Uint8Array): DecodedWireField[] {
  const fields: DecodedWireField[] = [];
  let offset = 0;
  while (offset < buffer.length) {
    const step = readNextWireField(buffer, offset);
    fields.push(step.field);
    offset = step.nextOffset;
  }
  return fields;
}

export function decodeUtf8Field(field: DecodedWireField): string {
  if (!field.bytesValue) {
    throw new Error(`Wire field ${field.fieldNumber} does not contain bytes.`);
  }
  return textDecoder.decode(field.bytesValue);
}
