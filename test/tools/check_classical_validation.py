"""Check the legacy solc dispatch and every reachable validator instruction in both builds.

Run after forge build for both profiles. Explore both arms of every conditional,
tracking literal return addresses through DUP/SWAP. All computed values are unknown.
Fail closed on an unresolved jump, unsupported instruction or changed dispatcher.
"""

import json
from pathlib import Path

MODULE = "GlauxClassicalPolicyValidator"
SELECTOR = bytes.fromhex("97003203")
# Stack effects for the instructions used by validateUserOp. Calls into the
# account and the verification backends are STATICCALLs. PUSH data is opaque.
EFFECTS = {
    (0, 1): {0x30, 0x33, 0x34, 0x36, 0x38, 0x3D, 0x46, 0x59, 0x5A},
    (1, 0): {0x50},
    (1, 1): {0x15, 0x19, 0x35, 0x3B, 0x3F, 0x51, 0x54},
    (2, 0): {0x52, 0x53, 0x55},
    (2, 1): {*range(0x01, 0x08), 0x0A, 0x0B, *range(0x10, 0x15), 0x16, 0x17, 0x18, *range(0x1A, 0x1E), 0x20},
    (3, 0): {0x37, 0x39, 0x3E, 0x5E},
    (3, 1): {0x08, 0x09},
    (6, 1): {0xFA},
}
STACK = {op: effect for effect, ops in EFFECTS.items() for op in ops}
FORBIDDEN = {0x42: "TIMESTAMP", 0x5D: "TSTORE"}


def jump_destinations(code: bytes) -> set[int]:
    """Find instruction boundaries that are valid EVM jump targets."""
    destinations = set()
    pc = 0
    while pc < len(code):
        op = code[pc]
        if op == 0x5B:
            destinations.add(pc)
        pc += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    return destinations


def entry_point(code: bytes, *, destinations: set[int] | None = None) -> int:
    """Follow the pinned compiler's binary search on msg.sig for calldata of at least four bytes."""
    if not code.startswith(bytes.fromhex("60806040526004361061")) or code[12:18] != bytes.fromhex("575f3560e01c"):
        raise ValueError("unexpected dispatch prefix")
    if destinations is None:
        destinations = jump_destinations(code)
    if int.from_bytes(code[10:12], "big") not in destinations:
        raise ValueError("invalid short-calldata dispatch target")
    pc = 18
    visited = set()
    while pc not in visited:
        visited.add(pc)
        if pc in destinations:
            pc += 1
        if pc + 11 > len(code) or code[pc : pc + 2] != b"\x80\x63" or code[pc + 7] != 0x61 or code[pc + 10] != 0x57:
            raise ValueError(f"unexpected selector dispatch at {pc:#x}")
        pivot = code[pc + 2 : pc + 6]
        comparison = code[pc + 6]
        target = int.from_bytes(code[pc + 8 : pc + 10], "big")
        if comparison not in (0x11, 0x14) or target not in destinations:
            raise ValueError(f"unexpected selector comparison at {pc:#x}")
        if comparison == 0x14 and pivot == SELECTOR:
            return target
        pc = target if comparison == 0x11 and pivot > SELECTOR else pc + 11
    raise ValueError("dispatch loop")


def reachable(code: bytes) -> set[int]:
    """Follow the selector's entry and all internal jumps, including shared subroutines."""
    destinations = jump_destinations(code)
    entry = entry_point(code, destinations=destinations)
    # solc leaves the selector on the stack on entry. Only PUSH literals
    # pointing at JUMPDEST can be internal jump addresses.
    pending = [(entry, (None,))]
    seen = set()
    visited = set()
    while pending:
        pc, incoming = pending.pop()
        if (pc, incoming) in seen:
            continue
        seen.add((pc, incoming))
        stack = list(incoming)
        while True:
            if pc >= len(code):
                raise ValueError("validation path runs past the bytecode")
            if len(stack) > 1024:
                raise ValueError(f"stack overflow at {pc:#x}")
            op = code[pc]
            visited.add(pc)
            if op in FORBIDDEN:
                raise ValueError(f"{FORBIDDEN[op]} reachable at {pc:#x}")
            if op in (0x00, 0xF3, 0xFD, 0xFE):
                if op in (0xF3, 0xFD) and len(stack) < 2:
                    raise ValueError(f"stack underflow at {pc:#x}")
                break
            if op in (0x56, 0x57):
                target = stack.pop()
                if target is None:
                    raise ValueError(f"unresolved jump at {pc:#x}")
                if op == 0x57:
                    stack.pop()
                pending.append((target, tuple(stack)))
                if op == 0x56:
                    break
            elif 0x5F <= op <= 0x7F:
                size = op - 0x5F
                if pc + size >= len(code):
                    raise ValueError(f"truncated PUSH at {pc:#x}")
                literal = int.from_bytes(code[pc + 1 : pc + 1 + size], "big")
                stack.append(literal if literal in destinations else None)
                pc += size
            elif 0x80 <= op <= 0x8F:
                stack.append(stack[-(op - 0x7F)])
            elif 0x90 <= op <= 0x9F:
                depth = op - 0x8E
                stack[-1], stack[-depth] = stack[-depth], stack[-1]
            elif op != 0x5B:
                if op not in STACK:
                    raise ValueError(f"unsupported instruction {op:#x} at {pc:#x}")
                reads, writes = STACK[op]
                for _ in range(reads):
                    stack.pop()
                stack.extend([None] * writes)
            pc += 1
    if not {0x54, 0x55, 0xFA, 0xF3} <= {code[pc] for pc in visited}:
        raise ValueError("incomplete validation path")
    return visited


if __name__ == "__main__":
    for directory in ("out", "out-osaka"):
        artifact = Path(directory, f"{MODULE}.sol", f"{MODULE}.json")
        runtime = bytes.fromhex(json.loads(artifact.read_bytes())["deployedBytecode"]["object"][2:])
        print(f"{directory}: {len(reachable(runtime))} reachable instructions, no TIMESTAMP or TSTORE")
