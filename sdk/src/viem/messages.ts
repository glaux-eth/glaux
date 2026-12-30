// SPDX-License-Identifier: MIT

/**
 * The hashes behind `signMessage` and `signTypedData`: the EIP-191 personal message and EIP-712 typed data of any
 * application. The typed data that the account keys sign for the account itself is in `digests.ts`.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import { type Hex, type Hex32, WORD_LENGTH, bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "../bytes.js";
import { CodecError } from "../errors.js";
import { addressWord, readPlainArray, readPlainObject, requireAddress, uintWord } from "../strict.js";
import type { Fields } from "../support.js";
import { anyCaseHex, snapshotRecord } from "./userOperation.js";

/** A message to sign: text, or raw bytes. */
export type GlauxSignableMessage = string | { readonly raw: Hex | Uint8Array };

/** One member of an EIP-712 struct type. */
export interface GlauxTypedDataField {
  readonly name: string;
  readonly type: string;
}

/**
 * EIP-712 typed data. Without `types.EIP712Domain` the domain type lists the standard fields that `domain` has.
 *
 * The fields are untyped so that the generic `TypedDataDefinition` of viem is assignable. Each one is checked at run
 * time.
 */
export interface GlauxTypedData {
  readonly domain?: unknown;
  /** The member list of each struct type, by name: `Record<string, readonly GlauxTypedDataField[]>`. */
  readonly types?: unknown;
  /** The name of the struct type of `message`. */
  readonly primaryType: unknown;
  readonly message?: unknown;
}

/** `keccak256("\x19Ethereum Signed Message:\n" || length || message)`, as EIP-191 defines it. */
export function hashPersonalMessage(message: unknown): Hex32 {
  const bytes =
    typeof message === "string"
      ? utf8ToBytes(message)
      : hexToBytes(anyCaseHex(readPlainObject(message, ["raw"], "message", "a raw message")["raw"], "message.raw"));
  return bytesToHex(
    keccak_256(concatBytes(utf8ToBytes(`\x19Ethereum Signed Message:\n${bytes.length}`), bytes)),
  );
}

const DOMAIN_TYPE = "EIP712Domain";
const DOMAIN_FIELDS: readonly GlauxTypedDataField[] = [
  { name: "name", type: "string" },
  { name: "version", type: "string" },
  { name: "chainId", type: "uint256" },
  { name: "verifyingContract", type: "address" },
  { name: "salt", type: "bytes32" },
];
const IDENTIFIER_PATTERN = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const ARRAY_PATTERN = /^(.+)\[(?:([1-9][0-9]*))?\]$/;
const ARRAY_SUFFIX_PATTERN = /(?:\[(?:[1-9][0-9]*)?\])+$/;
const INTEGER_PATTERN = /^(u?)int([1-9][0-9]{0,2})$/;
const FIXED_BYTES_PATTERN = /^bytes([1-9][0-9]?)$/;
const INTEGER_TEXT_PATTERN = /^(?:-?[0-9]+|0x[0-9a-fA-F]+)$/;

type StructTypes = ReadonlyMap<string, readonly GlauxTypedDataField[]>;

function isBuiltIn(type: string): boolean {
  return (
    type === "address" || type === "bool" || type === "string" || type === "bytes" ||
    INTEGER_PATTERN.test(type) || FIXED_BYTES_PATTERN.test(type)
  );
}

function baseType(type: string): string {
  return type.replace(ARRAY_SUFFIX_PATTERN, "");
}

function isMemberType(type: string, types: StructTypes): boolean {
  if (types.has(type)) {
    return true;
  }
  const integer = INTEGER_PATTERN.exec(type);
  if (integer !== null) {
    const bits = Number(integer[2]);
    return bits >= 8 && bits <= 256 && bits % 8 === 0;
  }
  const fixed = FIXED_BYTES_PATTERN.exec(type);
  return fixed === null ? isBuiltIn(type) : Number(fixed[1]) <= WORD_LENGTH;
}

function readTypes(value: unknown, domain: Fields): StructTypes {
  const types = new Map<string, readonly GlauxTypedDataField[]>();
  for (const [name, list] of Object.entries(snapshotRecord(value, "types"))) {
    if (!IDENTIFIER_PATTERN.test(name) || isBuiltIn(name) || name === "uint" || name === "int") {
      throw new CodecError(`types.${name} must be the member list of a struct type`);
    }
    const seen = new Set<string>();
    types.set(
      name,
      readPlainArray(list, `types.${name}`).map((item, index) => {
        const member = readPlainObject(item, ["name", "type"], `types.${name}[${index}]`, "a struct member");
        const { name: memberName, type } = member;
        if (typeof memberName !== "string" || !IDENTIFIER_PATTERN.test(memberName) || typeof type !== "string") {
          throw new CodecError(`types.${name}[${index}] must have a name and a type`);
        }
        if (seen.has(memberName)) {
          throw new CodecError(`types.${name} has two members named ${memberName}`);
        }
        seen.add(memberName);
        return { name: memberName, type };
      }),
    );
  }
  if (!types.has(DOMAIN_TYPE)) {
    types.set(DOMAIN_TYPE, DOMAIN_FIELDS.filter((field) => domain[field.name] !== undefined));
  }
  for (const [name, members] of types) {
    for (const member of members) {
      if (!isMemberType(baseType(member.type), types)) {
        throw new CodecError(`types.${name}.${member.name} has an invalid member type`);
      }
    }
  }
  return types;
}

/** `encodeType` of EIP-712: the struct, then every struct it refers to in alphabetical order. */
function encodeType(primary: string, types: StructTypes): string {
  const found = new Set<string>();
  const visit = (type: string): void => {
    const name = baseType(type);
    const members = types.get(name);
    if (members === undefined || found.has(name)) {
      return;
    }
    found.add(name);
    members.forEach((member) => visit(member.type));
  };
  visit(primary);
  found.delete(primary);
  return [primary, ...[...found].sort()]
    .map((name) => `${name}(${(types.get(name) ?? []).map((member) => `${member.type} ${member.name}`).join(",")})`)
    .join("");
}

function integerWord(value: unknown, signed: boolean, bits: number, name: string): Uint8Array {
  let integer: bigint;
  if (typeof value === "bigint") {
    integer = value;
  } else if (Number.isSafeInteger(value) || (typeof value === "string" && INTEGER_TEXT_PATTERN.test(value))) {
    integer = BigInt(value as number | string);
  } else {
    throw new CodecError(`${name} must be an integer`);
  }
  const width = BigInt(signed ? bits - 1 : bits);
  if (integer >= 1n << width || integer < (signed ? -(1n << width) : 0n)) {
    throw new CodecError(`${name} is out of range for ${signed ? "int" : "uint"}${bits}`);
  }
  return uintWord(BigInt.asUintN(256, integer));
}

/** The 32-byte word of one member, as `encodeData` of EIP-712 places it. */
function encodeValue(type: string, value: unknown, types: StructTypes, name: string, ancestors: Set<unknown>): Uint8Array {
  const array = ARRAY_PATTERN.exec(type);
  if (array !== null) {
    const [, item = "", size = ""] = array;
    const entries = readPlainArray(value, name);
    if (size !== "" && entries.length !== Number(size)) {
      throw new CodecError(`${name} must be an array that fits ${type}`);
    }
    const hash = keccak_256.create();
    for (const [index, entry] of entries.entries()) {
      hash.update(encodeValue(item, entry, types, `${name}[${index}]`, ancestors));
    }
    return hash.digest();
  }
  if (types.has(type)) {
    return hashStruct(type, value, types, name, ancestors);
  }
  if (type === "string") {
    if (typeof value !== "string") {
      throw new CodecError(`${name} must be a string`);
    }
    return keccak_256(utf8ToBytes(value));
  }
  if (type === "bytes") {
    return keccak_256(hexToBytes(anyCaseHex(value, name)));
  }
  if (type === "bool") {
    if (typeof value !== "boolean") {
      throw new CodecError(`${name} must be a boolean`);
    }
    return uintWord(value ? 1n : 0n);
  }
  if (type === "address") {
    return addressWord(requireAddress(value, name));
  }
  const integer = INTEGER_PATTERN.exec(type);
  if (integer !== null) {
    return integerWord(value, integer[1] === "", Number(integer[2]), name);
  }
  const fixed = FIXED_BYTES_PATTERN.exec(type);
  if (fixed !== null && Number(fixed[1]) <= WORD_LENGTH) {
    const word = new Uint8Array(WORD_LENGTH);
    word.set(hexToBytes(anyCaseHex(value, name, Number(fixed[1]))));
    return word;
  }
  throw new CodecError(`${name} has the unknown type ${type}`);
}

function hashStruct(type: string, value: unknown, types: StructTypes, name: string, ancestors: Set<unknown>): Uint8Array {
  if (ancestors.has(value)) {
    throw new CodecError(`${name} contains a circular struct reference`);
  }
  const record = snapshotRecord(value, name);
  const members = types.get(type) ?? [];
  const hash = keccak_256.create().update(keccak_256(utf8ToBytes(encodeType(type, types))));
  ancestors.add(value);
  for (const member of members) {
    hash.update(encodeValue(member.type, record[member.name], types, `${name}.${member.name}`, ancestors));
  }
  ancestors.delete(value);
  return hash.digest();
}

/**
 * `keccak256(0x1901 || domainSeparator || hashStruct(message))`, as EIP-712 defines it.
 *
 * A member that is missing or that does not fit its type is refused with `CodecError`. Members of the message that
 * its type does not list are not part of the hash.
 */
export function hashTypedData(typedData: GlauxTypedData): Hex32 {
  const fields = snapshotRecord(typedData, "typedData");
  const domain = fields["domain"] === undefined ? Object.create(null) as Fields : snapshotRecord(fields["domain"], "domain");
  const primaryType = fields["primaryType"];
  const types = readTypes(primaryType === DOMAIN_TYPE && fields["types"] === undefined ? {} : fields["types"], domain);
  if (typeof primaryType !== "string" || !types.has(primaryType)) {
    throw new CodecError("primaryType must name a struct of types");
  }
  const domainHash = hashStruct(DOMAIN_TYPE, domain, types, "domain", new Set());
  const prefix = Uint8Array.of(0x19, 0x01);
  if (primaryType === DOMAIN_TYPE) {
    if (fields["message"] !== undefined) {
      throw new CodecError("message must be absent when primaryType is EIP712Domain");
    }
    return bytesToHex(keccak_256(concatBytes(prefix, domainHash)));
  }
  return bytesToHex(
    keccak_256(
      concatBytes(
        prefix,
        domainHash,
        hashStruct(primaryType, fields["message"], types, "message", new Set()),
      ),
    ),
  );
}
