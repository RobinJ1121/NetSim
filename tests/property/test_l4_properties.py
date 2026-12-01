import contextlib
from ipaddress import IPv4Address

from hypothesis import given
from hypothesis import strategies as st

from helpers.strategies import frames, ipv4s, udps
from netsim.packets import UDP, ParseError, fix_checksums, parse_frame


@given(udps, ipv4s, ipv4s)
def test_udp_roundtrip_with_valid_checksum(udp: UDP, src: IPv4Address, dst: IPv4Address) -> None:
    parsed = UDP.unpack(udp.pack(src, dst), src, dst)
    assert parsed == udp
    assert parsed.checksum_valid


@given(frames())
def test_valid_frames_parse_with_valid_checksums(frame: bytes) -> None:
    parsed = parse_frame(frame)
    assert parsed.raw == frame
    assert parsed.checksums_valid
    assert fix_checksums(frame) == frame


@given(st.binary(max_size=120))
def test_arbitrary_bytes_only_raise_parse_error(data: bytes) -> None:
    with contextlib.suppress(ParseError):
        parse_frame(data)


@given(frames(), st.data())
def test_mutated_frames_are_valid_after_fix_checksums(frame: bytes, data: st.DataObject) -> None:
    raw = bytearray(frame)
    for _ in range(data.draw(st.integers(min_value=1, max_value=4))):
        raw[data.draw(st.integers(min_value=0, max_value=len(raw) - 1))] = data.draw(
            st.integers(min_value=0, max_value=255)
        )
    fixed = fix_checksums(bytes(raw))  # must never raise
    assert len(fixed) == len(raw)
    try:
        parsed = parse_frame(fixed)
    except ParseError:
        return
    assert parsed.checksums_valid
