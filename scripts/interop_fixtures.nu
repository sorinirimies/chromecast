# Neutral cross-language interop fixtures.
#
# The fixtures in fixtures/interop/ are language-neutral: textproto inputs are
# encoded by protoc, then framed exactly as Cast v2 requires (a 4-byte
# big-endian length followed by the protobuf body). Both implementations must
# accept these bytes unchanged; neither language owns the expected values.
#
# `main --check` regenerates everything in a task-owned temporary directory and
# fails when the committed fixtures differ, so drift is caught in a review.
# `main --blood-out PATH` additionally writes a Blood module of hex constants for
# tests that cannot read files, since the package grants no Fs capability.
#
# Development tooling only: never required to build or use either library.

const INTEROP = "fixtures/interop"
const PROTO = "fixtures/interop/cast_channel_subset.proto"

# One row per protobuf case. `name` is the fixture key and the case file stem.
const CASES = [
    {
        name: "connect_minimal"
        description: "CONNECT with default-valued proto2 fields omitted; a decoder must accept the short form."
        namespace: "urn:x-cast:com.google.cast.tp.connection"
    }
    {
        name: "connect_explicit_defaults"
        description: "The same CONNECT with protocol_version and payload_type written explicitly."
        namespace: "urn:x-cast:com.google.cast.tp.connection"
    }
    {
        name: "heartbeat_ping"
        description: "Receiver heartbeat PING addressed from the sender to receiver-0."
        namespace: "urn:x-cast:com.google.cast.tp.heartbeat"
    }
    {
        name: "heartbeat_pong"
        description: "Heartbeat PONG addressed from receiver-0 back to the sender."
        namespace: "urn:x-cast:com.google.cast.tp.heartbeat"
    }
    {
        name: "media_load_buffered"
        description: "Buffered media LOAD to an application transport; the content URL is a reserved, non-routable example."
        namespace: "urn:x-cast:com.google.cast.media"
    }
    {
        name: "deviceauth_binary"
        description: "Binary DeviceAuth payload of 16 caller-supplied nonce bytes; not a valid signature or proof."
        namespace: "urn:x-cast:com.google.cast.tp.deviceauth"
    }
]

# Two lowercase hex digits for one byte value.
export def hex2 [value: int]: nothing -> string {
    let digits = "0123456789abcdef"
    let byte = ($value mod 256)
    let high = (($byte / 16) | math floor | into int)
    let low = ($byte mod 16)
    [$high $low]
    | each {|digit| $digits | str substring $digit..<($digit + 1) }
    | str join
}

# Big-endian bytes for an unsigned 32-bit length.
export def u32be [value: int]: nothing -> string {
    [24 16 8 0]
    | each {|shift| hex2 (($value / (2 ** $shift | into int)) | math floor | into int) }
    | str join
}

# The canonical Cast v2 frame: length prefix plus protobuf body.
export def frame [body_hex: string]: nothing -> string {
    let bytes = (($body_hex | str length) / 2 | into int)
    (u32be $bytes) + $body_hex
}

# A minimal mDNS query for one PTR question. The transaction id is zero and no
# flags are set; implementations must not require a particular transaction id.
export def dns_query [labels: list<string>, qtype: int = 12]: nothing -> string {
    let header = "000000000001000000000000"
    let qname = ($labels | each {|label|
        if ($label | str length) > 63 or ($label | str length) == 0 {
            error make {msg: $"invalid DNS label: ($label)"}
        }
        (hex2 ($label | str length)) + ($label | encode hex | str lowercase)
    } | str join)
    let tail = "00" + (hex2 (($qtype / 256) | math floor)) + (hex2 ($qtype mod 256)) + "0001"
    $header + $qname + $tail
}

# Encode one textproto case with protoc, then prove the bytes round-trip.
def encode_case [root: string, work: string, name: string]: nothing -> string {
    let proto = ($root | path join $PROTO)
    let input = ($root | path join $INTEROP | path join "cases" | path join $"($name).textproto")
    let body = ([$work $"($name).bin"] | path join)
    let decoded = ([$work $"($name).textproto"] | path join)
    let again = ([$work $"($name).re.bin"] | path join)
    open --raw $input | ^protoc "--encode=cast_channel.CastMessage" $"--proto_path=($root | path join $INTEROP)" $proto o+e> $body
    open --raw $body | ^protoc "--decode=cast_channel.CastMessage" $"--proto_path=($root | path join $INTEROP)" $proto o+e> $decoded
    open --raw $decoded | ^protoc "--encode=cast_channel.CastMessage" $"--proto_path=($root | path join $INTEROP)" $proto o+e> $again
    let bytes = (open --raw $body | encode hex | str lowercase)
    if $bytes != (open --raw $again | encode hex | str lowercase) {
        error make {msg: $"protoc does not round-trip ($name)"}
    }
    let decoded_text = (open --raw $decoded)
    for required in ["source_id" "destination_id" "namespace" "payload"] {
        if not ($decoded_text | str contains $required) {
            error make {msg: $"($name) lost ($required) through protoc"}
        }
    }
    $bytes
}

# Build the whole fixture document as JSON text.
export def build [root: string]: nothing -> string {
    let work = (^mktemp -d ($env.HOME | path join ".cache" "humbra-cast-interop.XXXXXX") | str trim)
    try {
        mkdir ([$work "cases"] | path join)
        let cases = ($CASES | each {|case|
            let body = (encode_case $root $work $case.name)
            {
                name: $case.name
                description: $case.description
                namespace: $case.namespace
                body_hex: $body
                body_len: (($body | str length) / 2 | into int)
                framed_hex: (frame $body)
            }
        })
        let query = (dns_query ["_googlecast" "_tcp" "local"])
        {
            schema: 1
            framing: "4-byte unsigned big-endian body length followed by the CastMessage protobuf; protocol version 0, unchunked only."
            payload_types: {utf8: 0, binary: 1}
            cases: $cases
            mdns: {
                query_hex: $query
                query_len: (($query | str length) / 2 | into int)
                description: "PTR question for _googlecast._tcp.local with transaction id 0, QCLASS IN."
            }
        }
    } finally {
        rm -rf $work
    }
    | to json --indent 2
}

# A Blood module of hex constants, for tests the compiler cannot give Fs access.
export def blood_module [document: string]: nothing -> string {
    let fixtures = ($document | from json)
    mut lines = [
        "//! Generated by scripts/interop_fixtures.nu --blood-out; do not edit."
        "//! Golden Cast v2 frames shared with the Rust implementation."
        ""
        "namespace humbra_cast.interop"
        ""
    ]
    for entry in $fixtures.cases {
        $lines = ($lines | append $"/// ($entry.name): ($entry.description)")
        $lines = ($lines | append $"pub const ($entry.name | str uppercase | str replace -a '-' '_')_FRAME_HEX: str = \"($entry.framed_hex)\"")
        $lines = ($lines | append "")
    }
    $lines = ($lines | append "/// PTR query for _googlecast._tcp.local, transaction id 0.")
    $lines = ($lines | append $"pub const MDNS_QUERY_HEX: str = \"($fixtures.mdns.query_hex)\"")
    ($lines | str join (char newline)) + (char newline)
}

def main [
    --check        # fail instead of writing when committed fixtures are stale
    --blood-out: path  # also write a Blood constants module here
] {
    let root = ($env.FILE_PWD | path dirname)
    let document = (build $root)
    let target = ($root | path join $INTEROP | path join "fixtures.json")
    if $check {
        let committed = (open --raw $target)
        if (($committed | str trim) != ($document | str trim)) {
            error make {msg: $"($INTEROP)/fixtures.json is stale; run nu scripts/interop_fixtures.nu"}
        }
        print -e $"ok ($target)"
    } else {
        $document | save --force $target
        print -e $"wrote ($target)"
    }
    if $blood_out != null {
        if $check {
            error make {msg: "--check does not write Blood constants"}
        }
        blood_module $document | save --force $blood_out
        print -e $"wrote ($blood_out)"
    }
}
