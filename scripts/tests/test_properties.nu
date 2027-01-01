use std/assert
use ../properties.nu lane

# Lanes deliberately separate example/seed runs from tape fuzz and token replay.
def main [] {
    assert equal (lane seed | length) 2
    assert equal (lane seed | get 0.3) native
    assert equal (lane seed | get 1.3) vm
    assert equal (lane fuzz | get 0.4) "--fuzz"
    assert equal (lane replay bt1_example | get 0) ["test" "--engine" "vm" "--replay" "bt1_example"]
    let bad_token = (try { lane replay bt1_; false } catch { true })
    let bad_mode = (try { lane bogus; false } catch { true })
    assert $bad_token
    assert $bad_mode
    print -e "property lane arguments: ok"
}
