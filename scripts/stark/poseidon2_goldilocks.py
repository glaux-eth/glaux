# SPDX-License-Identifier: MIT
"""Plonky3 width-8 Poseidon2 for the experimental non-ZK preimage STARK.

Constants, diagonal and known answer from goldilocks/src/poseidon2.rs,
Plonky3/Plonky3@4faefa94a1b58c5693e7f1151034e23cd1d4cec6 (MIT or Apache-2.0).

Openings can reveal the witness. This does not prove SLH-DSA signatures.
Never use this proof alone for authorization.
"""

from math import prod

from eth_hash.auto import keccak

from .goldilocks2 import ROWS, P, limb

FULL_ROWS = (1, 2, 3, 4, 27, 28, 29, 30)
PARTIAL_ROWS = tuple(range(5, 27))
KAT_INPUT = tuple(range(8))
KAT_OUTPUT = (
    0x020CF04A1B214D14,
    0x84E14AAAEACAED25,
    0x1AE0F640E81C7457,
    0xA4D204CBAEB0D8A5,
    0x0CF637B627B3A7FF,
    0x788D304D948B486B,
    0x7327133EA1949AF4,
    0xF415ABB924DA395B,
)
DIAG = (
    0xFFFFFFFEFFFFFFFF,
    0x0000000000000001,
    0x0000000000000002,
    0x7FFFFFFF80000001,
    0x0000000000000003,
    0x7FFFFFFF80000000,
    0xFFFFFFFEFFFFFFFE,
    0xFFFFFFFEFFFFFFFD,
)
FULL = (
    (
        0xDD5743E7F2A5A5D9,
        0xCB3A864E58ADA44B,
        0xFFA2449ED32F8CDC,
        0x42025F65D6BD13EE,
        0x7889175E25506323,
        0x34B98BB03D24B737,
        0xBDCC535ECC4FAA2A,
        0x5B20AD869FC0D033,
    ),
    (
        0xF1DDA5B9259DFCB4,
        0x27515210BE112D59,
        0x4227D1718C766C3F,
        0x26D333161A5BD794,
        0x49B938957BF4B026,
        0x4A56B5938B213669,
        0x1120426B48C8353D,
        0x6B323C3F10A56CAD,
    ),
    (
        0xCE57D6245DDCA6B2,
        0xB1FC8D402BBA1EB1,
        0xB5C5096CA959BD04,
        0x6DB55CD306D31F7F,
        0xC49D293A81CB9641,
        0x1CE55A4FE979719F,
        0xA92E60A9D178A4D1,
        0x002CC64973BCFD8C,
    ),
    (
        0xCEA721CCE82FB11B,
        0xE5B55EB8098ECE81,
        0x4E30525C6F1DDD66,
        0x43C6702827070987,
        0xACA68430A7B5762A,
        0x3674238634DF9C93,
        0x88CEE1C825E33433,
        0xDE99AE8D74B57176,
    ),
    (
        0x014EF1197D341346,
        0x9725E20825D07394,
        0xFDB25AEF2C5BAE3B,
        0xBE5402DC598C971E,
        0x93A5711F04CDCA3D,
        0xC45A9A5B2F8FB97B,
        0xFE8946A924933545,
        0x2AF997A27369091C,
    ),
    (
        0xAA62C88E0B294011,
        0x058EB9D810CE9F74,
        0xB3CB23ECED349AE4,
        0xA3648177A77B4A84,
        0x43153D905992D95D,
        0xF4E2A97CDA44AA4B,
        0x5BAA2702B908682F,
        0x082923BDF4F750D1,
    ),
    (
        0x98AE09A325893803,
        0xF8A6475077968838,
        0xCEB0735BF00B2C5F,
        0x0A1A5D953888E072,
        0x2FCB190489F94475,
        0xB5BE06270DEC69FC,
        0x739CB934B09ACF8B,
        0x537750B75EC7F25B,
    ),
    (
        0xE9DD318BAE1F3961,
        0xF7462137299EFE1A,
        0xB1F6B8EEE9ADB940,
        0xBDEBCC8A809DFE6B,
        0x40FC1F791B178113,
        0x3AC1C3362D014864,
        0x9A016184BDB8AEBA,
        0x95F2394459FBC25E,
    ),
)
PARTIAL = (
    0x488897D85FF51F56,
    0x1140737CCB162218,
    0xA7EEB9215866ED35,
    0x9BD2976FEE49FCC9,
    0xC0C8F0DE580A3FCC,
    0x4FB2DAE6EE8FC793,
    0x343A89F35F37395B,
    0x223B525A77CA72C8,
    0x56CCB62574AAA918,
    0xC4D507D8027AF9ED,
    0xA080673CF0B7E95C,
    0xF0184884EB70DCF8,
    0x044F10B0CB3D5C69,
    0xE9E3F7993938F186,
    0x1B761C80E772F459,
    0x606CEC607A1B5FAC,
    0x14A0C2E1D45F03CD,
    0x4EACE8855398574F,
    0xF905CA7103EFF3E6,
    0xF8C8F8D20862C059,
    0xB524FE8BDD678E5A,
    0xFBB7865901A1EC41,
)


def _reduce(v):
    return v % P if isinstance(v, int) else v


def external(state):
    """Plonky3 MDSMat4 on each block, then add the column sums."""

    def block(a, b, c, d):
        return (2 * a + 3 * b + c + d, a + 2 * b + 3 * c + d, a + b + 2 * c + 3 * d, 3 * a + b + c + 2 * d)

    lo, hi = block(*state[:4]), block(*state[4:])
    return tuple(_reduce(v + a + b) for half in (lo, hi) for v, a, b in zip(half, lo, hi))


def internal(state):
    total = sum(state)
    return tuple(_reduce(total + d * x) for d, x in zip(DIAG, state))


def trace(state):
    if len(state) != 8 or any(type(v) is not int or not 0 <= v < P for v in state):
        raise ValueError("expected eight canonical lanes")
    result = [tuple(state), external(state)]
    for i in range(1, 31):
        row = result[-1]
        if i in FULL_ROWS:
            constants = FULL[FULL_ROWS.index(i)]
            result.append(external([pow(x + c, 7, P) for x, c in zip(row, constants)]))
        else:
            result.append(internal((pow(row[0] + PARTIAL[i - 5], 7, P), *row[1:])))
    return result


def permute(state):
    return trace(state)[-1]


def check_kat():
    return permute(KAT_INPUT) == KAT_OUTPUT


def interpolate(indices, values):
    """Ascending monomials. At a subgroup point a, (X^32-1)'(a) = 32/a.
    Multiplication by the complement therefore normalizes each Lagrange basis.
    """
    coefficients = [0] * len(indices)
    for i, value in zip(indices, values, strict=True):
        complement = prod(ROWS[i] - ROWS[j] for j in range(32) if j not in indices)
        inv32 = 17870283317245378561
        basis = [value * ROWS[i] * inv32 * complement % P]
        for j in indices:
            if i != j:
                basis = [(b - ROWS[j] * a) % P for a, b in zip([*basis, 0], [0, *basis])]
        coefficients = [(a + b) % P for a, b in zip(coefficients, basis)]
    return tuple(coefficients)


COEFFICIENTS = tuple(interpolate(FULL_ROWS, column) for column in zip(*FULL)) + (interpolate(PARTIAL_ROWS, PARTIAL),)
TABLE = b"".join(limb(c) for polynomial in COEFFICIENTS for c in polynomial)
CONSTANTS_DIGEST = keccak(TABLE)
PROGRAM_ID = keccak(b"glaux.poseidon2.deepfri.v1" + CONSTANTS_DIGEST)
