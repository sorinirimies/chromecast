# Developer-only Blood property lanes. Run from any directory with Nushell installed.
def run-blood [args: list<string>] {
    print -e $"+ blood ($args | str join ' ')"
    let result = (with-env {BLOOD_NO_VERDICT_CACHE: "1"} { ^blood ...$args | complete })
    if ($result.stdout | is-not-empty) { print -n $result.stdout }
    if ($result.stderr | is-not-empty) { print -e $result.stderr }
    if $result.exit_code != 0 {
        error make {msg: $"blood exited ($result.exit_code)"}
    }
}

# Return Blood arguments without executing; `--replay` cannot be combined with a target.
export def lane [mode: string, token?: string] {
    if $mode == "replay" {
        let replay = ($token | default "")
        if not ($replay | str starts-with "bt1_") or ($replay | str length) <= 4 {
            error make {msg: "replay requires the complete bt1_ token printed by blood test"}
        }
        [["test" "--engine" "vm" "--replay" $replay]]
    } else if $mode == "seed" {
        [["test" "src/property_tests.blood" "--engine" "native" "--seeds" "0:128"]
         ["test" "src/property_tests.blood" "--engine" "vm" "--seeds" "0:128"]]
    } else if $mode == "fuzz" {
        [["test" "src/property_tests.blood" "--engine" "vm" "--fuzz" "1000"]]
    } else {
        error make {msg: "usage: nu scripts/properties.nu [seed|fuzz|replay] [bt1_TOKEN]"}
    }
}

# `seed` sweeps deterministic cases; `fuzz` searches VM tapes; `replay` runs a bt1_ token.
def main [mode: string = "seed", token?: string] {
    cd ($env.FILE_PWD | path dirname)
    let commands = (lane $mode $token)
    run-blood ["--version"]
    for args in $commands { run-blood $args }
}
