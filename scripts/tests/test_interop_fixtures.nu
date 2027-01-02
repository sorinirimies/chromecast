use std/assert
use ../interop_fixtures.nu [frame dns_query hex2 u32be]

# The committed fixtures are the contract both languages decode; keep their
# framing and shape honest without re-running protoc.
def fixtures-path []: nothing -> path {
    $env.FILE_PWD | path dirname | path dirname | path join "fixtures/interop/fixtures.json"
}

def main [] {
    # Byte helpers.
    assert equal (hex2 0) "00"
    assert equal (hex2 11) "0b"
    assert equal (hex2 255) "ff"
    assert equal (u32be 0) "00000000"
    assert equal (u32be 84) "00000054"
    # Masked before formatting, so an out-of-range caller byte still yields two digits.
    assert equal (hex2 256) "00"

    # Framing: the prefix carries the body length, not the frame length.
    let body = "1200"
    assert equal (frame $body) "000000021200"
    assert equal (frame "") "00000000"

    # The canonical mDNS query: header, labels, PTR, IN.
    assert equal (dns_query ["_googlecast" "_tcp" "local"]) ("000000000001000000000000"
        + "0b5f676f6f676c6563617374"
        + "045f746370"
        + "056c6f63616c"
        + "00"
        + "000c0001")
    let too_long = (try { dns_query [("a" | fill --character "x" --width 64)]; false } catch { true })
    assert $too_long

    # Committed fixtures: prefix equals body length, and every byte is hex.
    let fixtures = (open (fixtures-path))
    assert equal $fixtures.schema 1
    assert equal ($fixtures.cases | length) 6
    for case in $fixtures.cases {
        let body_len = (($case.body_hex | str length) / 2 | into int)
        let framed_len = (($case.framed_hex | str length) / 2 | into int)
        assert equal $case.body_len $body_len $"($case.name) body_len"
        assert equal $framed_len ($body_len + 4) $"($case.name) framed length"
        assert equal ($case.framed_hex | str substring 0..<8) (u32be $body_len) $"($case.name) prefix"
        assert equal ($case.framed_hex | str substring 8..) $case.body_hex $"($case.name) body"
        assert (($case.framed_hex | str lowercase) == $case.framed_hex) $"($case.name) lowercase hex"
        assert (($case.framed_hex | str length) mod 2 == 0) $"($case.name) whole bytes"
        assert ($case.namespace | str starts-with "urn:x-cast:com.google.cast.") $"($case.name) namespace"
    }
    assert equal ($fixtures.mdns.query_hex | str substring 0..<24) "000000000001000000000000"
    assert equal ($fixtures.mdns.query_hex | str substring 24..) ("0b5f676f6f676c6563617374"
        + "045f746370" + "056c6f63616c" + "00" + "000c0001")

    print -e "interop fixtures: ok"
}
