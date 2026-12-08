# Policy checks for Dockerfiles, run with Conftest (Open Policy Agent).
# Each "deny" rule is one control. If any rule matches, the pipeline fails with the message.
package main

import rego.v1

# instructions: flattens Conftest's Dockerfile input into one list of instructions
# (Conftest has used both a flat list and a list-of-lists over time, so we accept both).
instructions contains i if {
	some x in input
	is_object(x)
	i := x
}

instructions contains i if {
	some x in input
	is_array(x)
	some i in x
}

# cmds: returns every instruction of one type, for example cmds("from").
cmds(c) := [i | some i in instructions; lower(i.Cmd) == c]

# is_pipeline_arg: true when FROM uses the digest-pinned base passed in by the pipeline.
is_pipeline_arg(v) if v in {"${BASE_IMAGE}", "$BASE_IMAGE"}

# Rule: every FROM must be the pipeline's pinned base, or pinned by digest itself.
deny contains msg if {
	some f in cmds("from")
	image := f.Value[0]
	not is_pipeline_arg(image)
	not contains(image, "@sha256:")
	msg := sprintf("FROM '%s' must be pinned by digest (image@sha256:...)", [image])
}

# Rule: the moving 'latest' tag is never allowed.
deny contains msg if {
	some f in cmds("from")
	contains(lower(f.Value[0]), ":latest")
	msg := sprintf("FROM '%s' uses the 'latest' tag", [f.Value[0]])
}

# Rule: there must be a USER instruction, so the image does not default to root.
deny contains "Dockerfile has no USER instruction; images must run as non-root" if {
	count(cmds("user")) == 0
}

# Rule: at least one USER must be non-root. "USER 0" is allowed for build steps, but the
# image has to switch to a normal user too. (The container tests also check the final user.)
deny contains msg if {
	users := cmds("user")
	count(users) > 0
	not any_non_root_user(users)
	msg := "every USER instruction is root; switch to a non-root user at the end"
}

# any_non_root_user: true if at least one USER instruction names a non-root user.
any_non_root_user(users) if {
	some u in users
	not is_root(u.Value[0])
}

# is_root: true for the usual ways of writing the root user.
is_root(v) if lower(split(v, ":")[0]) in {"root", "0"}

# Rule: ADD can pull remote URLs and auto-extract archives; use COPY instead (CIS 4.9).
deny contains "use COPY instead of ADD (CIS Docker 4.9)" if {
	count(cmds("add")) > 0
}

# Rule: no "curl ... | sh" style installs; they run unverified code during the build.
deny contains msg if {
	some r in cmds("run")
	cmd := concat(" ", r.Value)
	regex.match(`(curl|wget)[^|]*\|\s*(ba)?sh`, cmd)
	msg := sprintf("RUN pipes a download straight into a shell: %s", [cmd])
}

# Rule: no sudo inside images (CIS Docker 4, Dockle DKL-DI-0001).
deny contains msg if {
	some r in cmds("run")
	cmd := concat(" ", r.Value)
	regex.match(`(^|[\s;&|])sudo\s`, cmd)
	msg := sprintf("RUN uses sudo: %s", [cmd])
}
