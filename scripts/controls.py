"""Write docs/NIST_800_171.md, the NIST SP 800-171 Rev. 2 control map.

Each requirement the kernel bears on: what the kernel does, the tests that
show it, and what is left to the operating organization or not built.

    python scripts/controls.py           write the file
    python scripts/controls.py --check   exit 1 if it is out of date, a cited
                                         test or page is missing, or the 110
                                         requirements are not all accounted for

The map is input to an organization's system security plan and assessment.
It is not an assessment. Stdlib only; the tests are read, not run.
"""

import argparse
import ast
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTS = REPO_ROOT / "tests"
DOCS = REPO_ROOT / "docs"
MAP = DOCS / "NIST_800_171.md"

# Requirements per family in SP 800-171 Rev. 2, 110 in all.
FAMILIES = {
    "3.1": ("Access Control", 22),
    "3.2": ("Awareness and Training", 3),
    "3.3": ("Audit and Accountability", 9),
    "3.4": ("Configuration Management", 9),
    "3.5": ("Identification and Authentication", 11),
    "3.6": ("Incident Response", 3),
    "3.7": ("Maintenance", 6),
    "3.8": ("Media Protection", 9),
    "3.9": ("Personnel Security", 2),
    "3.10": ("Physical Protection", 6),
    "3.11": ("Risk Assessment", 3),
    "3.12": ("Security Assessment", 4),
    "3.13": ("System and Communications Protection", 16),
    "3.14": ("System and Information Integrity", 7),
}

IMPLEMENTED, PARTIAL, GAP = "Implemented", "Partial", "Gap"
STATUSES = (IMPLEMENTED, PARTIAL, GAP)

# (requirement, short title, status, what the kernel does, what is left,
#  pages under docs/ or the repository root, tests)
ROWS = [
    (
        "3.1.1",
        "Limit access to authorized users, processes acting for them, and devices",
        PARTIAL,
        (
            "With `NGARI_OPERATOR_AUTH=card`, the key, state and role commands run only "
            "for an operator whose pinned PIV/CAC certificate, card and PIN check. An "
            "agent is registered only when a manifest signed by its sponsor checks. "
            "The data directory is owner-only. With `NGARI_API_SERVICE=1` a "
            "process of the kernel's own user or root calls the kernel over a Unix "
            "socket only when the uid the operating system gives for it is in the "
            "policy file, and each call is recorded with that uid and pid. The "
            "gateway service takes a connection only from a uid with the policy "
            "group `gateway` and serves a request only for a gateway key the key "
            "store accepts for that uid; each refusal of the uid or the key is the "
            "same 401, recorded folded. The gateway's proxy sends a prompt to the "
            "inference engine's port only when every socket listening there is "
            "owned by an allowed user (`NGARI_ENGINE_UID`; unset is the kernel's "
            "own user and root), checked before it connects and on each "
            "connection it makes. With the console on, its Unix socket takes a "
            "connection only from the user id the policy file gives the group "
            "`console`, never root or the kernel's own user, and a session opens "
            "only for an operator whose certificate is pinned, named and trusted. "
            "The console starts only with the kernel's user named "
            "(`NGARI_CONSOLE_KERNEL_USER`, never its own user) and sends nothing "
            "until each parent of its run directory belongs to root or that user "
            "and no group or other can write it (a sticky one excepted), and the "
            "run directory, the socket and the process at the other end belong to "
            "that user. An agent an operator suspended, or a runaway trip paused, "
            "has its model requests refused at entry, again before each request "
            "to an engine, and between the rounds of a tool loop and before a "
            "round's tools, so a stop that comes while a request is out sends "
            "nothing more. A task whose delegator is suspended or paused is "
            "refused or left waiting at its run and in its requests"
        ),
        (
            "The kernel starts the gateway service and its proxy only when "
            "NGARI_GATEWAY=1 is set, and with it unset nothing is started; "
            "python -m core.kernel starts no agent run, an application calls "
            "Gateway.launcher.run; inference engines stay reachable by host "
            "processes until the operating system confines them. "
            "A refusal reaches the audit log up to a minute late, counts "
            "held when the process is killed are lost, and a malformed, late, "
            "oversized or too busy request gets another status. The gate and the API service are off by default, and code that can "
            "import the kernel can call it. The service identifies a uid, not a "
            "person, and separates no other user from the kernel: only the "
            "kernel's own user and root can connect to the API service (the "
            "gateway takes the users of the group NGARI_GATEWAY_GROUP names). "
            "Of the uid tests cited, the "
            "ones that connect from another uid run only as real root (CI.md); "
            "the others give the service a peer's credentials. An agent already "
            "registered is not checked again until it registers or acts. The "
            "stop on model requests holds for requests made through the kernel's "
            "inference manager inside a task, and not for an engine an "
            "application calls itself. With "
            "`NGARI_ENGINE_UID` unset, any process of the kernel's user or root "
            "that listens on the engine's port while the engine is down is sent "
            "the prompt. Who is at the console's browser is what the console "
            "process reports (3.5.2). Host accounts"
        ),
        "PIV_CAC.md, AGENT_IDENTITY.md, API_SERVICE.md, GATEWAY.md, CONSOLE_API.md, CONSOLE_PROCESS.md",
        [
            "test_gateway_service.py::test_a_uid_the_policy_does_not_list_is_refused_with_its_request_unread",
            "test_gateway_service.py::test_every_refusal_is_the_same_401_and_is_recorded_with_its_reason",
            "test_gateway_service.py::test_the_socket_and_its_directory_are_owner_only",
            "test_api_service.py::test_a_uid_the_policy_does_not_list_is_refused_with_its_request_unread",
            "test_api_service.py::test_a_process_of_a_uid_that_is_not_listed_is_refused_by_a_real_kernel",
            "test_api_service.py::test_a_policy_that_does_not_check_stops_the_service",
            "test_operator_auth.py::test_a_card_that_is_not_pinned_is_refused",
            "test_operator_auth.py::test_without_pinned_certificates_nobody_passes",
            "test_data_plane.py::test_the_store_directories_are_owner_only",
            "test_agent_sponsorship.py::test_an_agent_with_no_manifest_is_refused_registers_nothing_and_is_recorded",
            "test_gateway_proxy.py::test_with_no_variable_the_owners_are_this_user_and_root",
            "test_gateway_proxy.py::test_an_impostor_that_binds_the_port_after_the_early_check_is_sent_nothing",
            "test_console_api.py::test_a_uid_without_the_console_group_is_refused_before_its_request_is_read",
            "test_console_api.py::test_uid_0_and_the_kernels_own_uid_are_refused_even_if_a_policy_lists_them",
            "test_console_api.py::test_a_pinned_certificate_from_outside_the_bundle_is_refused_chain",
            "test_console_process.py::test_the_console_does_not_start_without_a_kernel_user_that_is_not_its_own",
            "test_console_unit.py::test_a_parent_another_user_or_the_group_can_write_is_refused",
            "test_console_unit.py::test_a_parent_that_is_a_link_is_refused",
            "test_console_unit.py::test_a_socket_of_another_user_is_refused_though_the_directory_is_the_kernels",
            "test_agent_suspension.py::test_a_suspended_agents_call_is_refused_at_entry_and_resume_lets_it_through",
            "test_agent_suspension.py::test_a_pause_stops_a_running_tool_loop_at_its_next_round",
            "test_agent_suspension.py::test_a_stop_that_comes_while_a_request_is_out_runs_none_of_its_round",
            "test_agent_suspension.py::test_a_suspension_that_cannot_be_read_refuses_the_request",
        ],
    ),
    (
        "3.1.2",
        "Limit access to the transactions and functions each user may perform",
        PARTIAL,
        (
            "A roles file gives each gated command and each signature meaning the role "
            "it needs. An operator without it is refused and the refusal recorded. An "
            "agent may publish on, subscribe to, create tasks for, store and read "
            "only what its manifest lists, and each refusal is recorded. A call "
            "outside it goes through once only on an approval signed by a "
            "sponsor's card. A client of the API service may call only the methods "
            "of the groups its uid holds. With the console on, every console method "
            "names the least console role it needs, "
            "listing the open sessions needs `admin`, and no console method changes "
            "settings, roles or trust or takes a signature. A task one agent "
            "creates for another runs with only what both hold, and with a chain "
            "of tasks only what every agent in it holds; a call outside it is "
            "refused as `not held by delegator`. A task whose delegator a runaway "
            "trip paused waits, pending, until the trip is released, and one "
            "whose delegator is suspended or not registered is refused at its run "
            "and in its requests, the refusal naming the delegator and the way "
            "back (`agents resume` or `agents release`)"
        ),
        (
            "A tool is checked only when the application's dispatcher asks, and a "
            "task the application creates has no delegator. An agent "
            "is named by its caller, so the policy holds inside an application "
            "that passes ids truthfully, and a client of the API service names the "
            "agent with `by`, which the service does not bind to its uid. Of the "
            "group tests cited, the one that connects from another uid runs only as "
            "real root (CI.md). A console process that is taken over can open a "
            "session as any enrolled operator with a console role whose certificate "
            "it holds, and read what that operator's role reads, until the "
            "certificate is revoked or the role removed"
        ),
        "PIV_CAC.md, ESIGNATURES.md, API_SERVICE.md, CONSOLE_API.md",
        [
            "test_api_service.py::test_a_listed_uid_may_call_only_the_methods_of_its_groups",
            "test_api_service.py::test_a_process_of_a_listed_uid_is_held_to_its_groups_by_a_real_kernel",
            "test_operator_roles.py::test_every_gated_key_command_needs_admin",
            "test_operator_roles.py::test_an_operator_without_the_role_is_refused_and_recorded",
            "test_esignatures.py::test_with_roles_set_a_signer_needs_the_meanings_role",
            "test_agent_permissions.py::test_anything_not_listed_is_refused_and_recorded",
            "test_agent_permissions.py::test_every_public_method_of_the_kernel_has_a_policy_entry",
            "test_agent_permissions.py::test_data_under_no_listed_prefix_is_refused_and_recorded",
            "test_agent_permissions.py::test_a_tool_that_is_not_listed_is_refused_and_recorded",
            "test_agent_requests.py::test_an_approved_call_goes_through_once",
            "test_agent_requests.py::test_approving_needs_the_sponsor_role_and_is_recorded_when_refused",
            "test_console_api.py::test_every_console_method_names_its_least_role",
            "test_console_api.py::test_a_viewer_cannot_call_an_operator_method",
            "test_console_api.py::test_an_operator_who_is_not_admin_cannot_list_sessions_and_an_admin_can",
            "test_console_api.py::test_no_console_method_takes_a_signature_or_confirms",
            "test_console_api.py::test_the_phase_one_table_has_no_method_that_changes_governed_state",
            "test_agent_delegation.py::test_a_delegated_task_runs_with_only_what_the_delegator_also_holds",
            "test_agent_delegation.py::test_a_task_made_inside_a_delegated_task_is_delegated_down_the_chain",
            "test_agent_delegation.py::test_a_task_the_application_creates_has_no_delegator_and_none_is_recorded",
            "test_agent_suspension.py::test_a_queued_task_waits_under_a_paused_delegator_and_runs_after_the_release",
            "test_agent_suspension.py::test_a_queued_task_is_refused_under_a_suspended_delegator",
            "test_agent_suspension.py::test_the_refusal_for_a_delegator_names_it_and_the_way_back",
        ],
    ),
    (
        "3.1.3",
        "Control the flow of CUI",
        PARTIAL,
        (
            "Air-gap mode, on by default, keeps the kernel's own calls on the machine: "
            "an engine address that is not loopback, a model pull and a redirect off "
            "the machine are refused. Sandboxed agent code has no network interface. "
            "Between agents, a message moves only from a topic one may publish on "
            "to one another may subscribe to, and an agent stores and reads only "
            "under the key prefixes its manifest lists"
        ),
        ("Traffic the host or the inference engine makes"),
        "AIR_GAP.md, SANDBOX.md",
        [
            "test_air_gap.py::test_the_default_is_on_and_a_remote_endpoint_is_refused",
            "test_air_gap.py::test_everything_else_is_refused",
            "test_air_gap.py::test_a_redirect_off_loopback_is_never_followed",
            "test_security_claims.py::test_sandbox_runs_as_nobody_with_no_network",
            "test_agent_permissions.py::test_an_agent_does_what_its_manifest_lists",
            "test_agent_permissions.py::test_an_agent_with_no_data_prefix_reaches_no_data",
        ],
    ),
    (
        "3.1.4",
        "Separate the duties of individuals",
        PARTIAL,
        (
            "Separate roles for administering keys, authoring, reviewing, approving and "
            "sponsoring agents, each checked at the command or the signature. With "
            "the console, a change to its settings that the kernel derives as "
            "dangerous needs a second person who holds `console-approver` and is "
            "not the requester: enabling with a bind off loopback, setting a bind off "
            "loopback, any change of the allowlist other than narrowing a list "
            "that is not empty (emptying it included), an idle time above 300 "
            "seconds, a lifetime above 8 hours or a higher cap, TLS 1.2 for RSA "
            "cards, adding a CA or removing the last one, a longer CRL age limit, "
            "a CRL reset, and granting `console-operator` or `console-approver`; "
            "while nobody holds `console-approver` the second signer of that grant "
            "holds `admin`. Once a console version "
            "exists a new operator identity and a new `admin` grant count for "
            "console sessions and console change signatures only with a record "
            "signed by two admins of different persons"
        ),
        (
            "Who holds which role. Nothing stops one person holding every role. The "
            "key, state, agent and record commands take one operator's card and no "
            "second person, except `keys pin-operator` and `keys set-roles` "
            "adding `admin` once a console version exists. Enabling the console "
            "on loopback, replacing its server certificate, changing its banner, "
            "lowering a limit, removing a role or a CA while another stays, and a "
            "test login each need one admin. The "
            "command line's gate checks the operator files and `roles.json` as "
            "they stand, so an identity or a role that root writes by hand "
            "passes it. A person is what whoever pins asserts, not what the "
            "kernel proves, and the first grant of a console role is trust on first "
            "use: nothing the kernel reads tells a colleague from a second card of "
            "the requester"
        ),
        "PIV_CAC.md, ESIGNATURES.md, CHANGE_REQUESTS.md",
        [
            "test_esignatures.py::test_with_roles_set_a_signer_needs_the_meanings_role",
            "test_agent_manifests.py::test_a_sponsor_without_the_role_is_refused_and_recorded",
            "test_agent_requests.py::test_approving_needs_the_sponsor_role_and_is_recorded_when_refused",
            "test_change_requests.py::test_a_dangerous_change_needs_a_second_person",
            "test_change_requests.py::test_self_approval_is_refused",
            "test_console_settings.py::test_adding_a_ca_needs_two_persons_and_removing_one_needs_one",
            "test_pinning_records.py::test_the_same_person_cannot_be_the_second_admin",
            "test_pinning_records.py::test_two_admins_grant_admin_and_the_kernel_accepts_the_record",
        ],
    ),
    (
        "3.1.5",
        "Least privilege",
        PARTIAL,
        (
            "A gated command needs one named role. Agent code runs as `nobody` in a "
            "sandbox, under the restricted seccomp profile, with no network. The "
            "console process runs as a user of its own with no capabilities and "
            "may make no network socket but the listener it is handed, and its "
            "user may be neither root nor the kernel's own and holds no other "
            "group of the API service. A task has at most 4 delegators, and one "
            "whose `delegated_by` is longer or does not read is held with the "
            "reason `delegation` and never run"
        ),
        ("Privileges of host accounts. Installing and enabling the console's units"),
        "PIV_CAC.md, SANDBOX.md, CONSOLE_PROCESS.md",
        [
            "test_sandbox_boundary.py::test_the_restricted_profile_applies_by_default",
            "test_security_claims.py::test_sandbox_runs_as_nobody_with_no_network",
            "test_operator_roles.py::test_every_gated_key_command_needs_admin",
            "test_agent_permissions.py::test_a_call_that_names_no_agent_is_refused_and_recorded",
            "test_agent_suspension.py::test_a_suspension_holds_even_with_unsponsored_agents_allowed",
            "test_runaway_scheduler.py::test_a_delegation_of_four_is_created_and_of_five_refused",
            "test_agent_delegation.py::test_a_delegated_by_that_does_not_read_holds_its_task_and_not_the_queue",
            "test_console_unit.py::test_the_service_unit_carries_every_filter_the_page_lists",
            "test_console_api.py::test_the_console_group_cannot_go_to_uid_0_or_the_kernels_own_uid",
            "test_console_api.py::test_a_console_uid_with_another_group_is_refused_at_load",
            "test_console_api.py::test_a_process_of_the_console_uid_cannot_open_the_store",
        ],
    ),
    (
        "3.1.7",
        "Keep non-privileged users from privileged functions, and log their use",
        PARTIAL,
        (
            "With roles set, a gated command from an operator without the role is "
            "refused, and both the refusal and each permitted use are recorded with "
            "the operator's name. With the console on, a call that needs a role the "
            "session lacks is refused and counted, and each permitted read is "
            "recorded. `agents end-held`, which ends a task held with no trip, runs "
            "only with a named operator's card, and each end and each refusal is "
            "recorded (`held_task_ended`, `held_task_end_refused`)"
        ),
        (
            "The gate is opt-in, and calls to the Python API are not gated. The "
            "console writes its refusals folded by reason, source and fingerprint "
            "and its reads as one entry for each session each minute, so a single "
            "call is not a single entry. A refusal of an end made before the card "
            "is read names no operator, as none has been named"
        ),
        "PIV_CAC.md, CONSOLE_API.md",
        [
            "test_operator_roles.py::test_an_operator_without_the_role_is_refused_and_recorded",
            "test_operator_roles.py::test_an_admin_passes_and_the_role_is_recorded",
            "test_console_api.py::test_a_viewer_cannot_call_an_operator_method",
            "test_console_api.py::test_a_refusal_of_a_role_is_counted_and_written_folded",
            "test_console_api.py::test_reads_fold_into_one_entry_per_session_per_minute",
            "test_held_task_end.py::test_end_held_files_the_end_and_the_kernel_ends_the_task",
            "test_held_task_end.py::test_an_unknown_task_a_task_not_held_and_a_trip_hold_are_refused_before_the_card",
        ],
    ),
    (
        "3.1.8",
        "Limit unsuccessful logon attempts",
        PARTIAL,
        (
            "A wrong PIN is refused, recorded, and never tried again by the kernel. "
            "The operator gate, `changes sign`, `confirm` and `revert`, the "
            "possession signature, `keys card-check`, `agents resume`, `release`, "
            "`end-held`, `approve` and `deny`, `gateway keys mint`, `console disable` and "
            "`clock-ack`, and `changes withdraw` and `abort-pending` read the "
            "card's tries before sending the PIN. None sends it to a blocked card, "
            "and each refuses a card on its last two tries or fewer. `--final-try-ok` "
            "on `agents resume`, `release`, `end-held`, `approve` and `deny`, `gateway keys "
            "mint`, `console disable` and `clock-ack`, and `changes withdraw` and "
            "`abort-pending` sends it once to a card that is not blocked; the gate, "
            "`changes sign`, `confirm` and `revert`, the possession signature and "
            "`keys card-check` have no override. With the console on, a session "
            "opens at most 5 times a minute for one certificate and 30 in all"
        ),
        (
            "The retry counter and the lockout are the card's. The console limits "
            "the rate of logins and locks nothing: a certificate that keeps failing "
            "is refused each time, and the test login's PIN locks after 3 failures. "
            "`agents suspend` sends the PIN without reading the tries, as an "
            "emergency stop, and so do `agents sponsor`, `records sign` and `audit "
            "anchor --sign`: a script that loops one of them with a wrong PIN can "
            "block a card. A card whose tries cannot be read is warned of and sent "
            "the PIN; `keys card-check` refuses only when more than one card is "
            "inserted, the card cannot be tied to its token, or a YubiKey's "
            "metadata cannot be read"
        ),
        "PIV_CAC.md, AGENT_IDENTITY.md, CONSOLE_PROCESS.md",
        [
            "test_operator_auth.py::test_a_wrong_pin_is_refused_and_not_repeated",
            "test_operator_auth.py::test_the_gate_stops_a_wrong_pin_and_audits_the_failure",
            "test_console_web.py::test_logins_are_limited_per_certificate_before_they_reach_the_kernel",
            "test_console_test_login.py::test_three_failures_lock_until_a_new_enable",
            "test_agent_card_tries.py::test_resume_stops_before_the_pin_unless_told_to_go_on",
            "test_agent_card_tries.py::test_approve_and_deny_stop_before_the_pin_unless_told_to_go_on",
            "test_agent_card_tries.py::test_mint_stops_before_the_pin_unless_told_to_go_on",
            "test_agent_card_tries.py::test_a_blocked_card_is_never_sent_the_pin_even_when_told_to_go_on",
            "test_agent_card_tries.py::test_suspend_sends_the_pin_to_a_card_on_its_final_try",
            "test_agent_card_tries.py::test_a_card_whose_tries_are_unknown_is_warned_of_and_sent_the_pin",
            "test_runaway_release.py::test_a_release_on_a_card_at_its_final_try_is_refused_before_the_pin",
            "test_held_task_end.py::test_a_card_on_its_final_try_is_refused_before_the_pin",
            "test_console_trust.py::test_a_clock_acknowledgement_stops_before_the_pin_on_a_final_try",
        ],
    ),
    (
        "3.1.9",
        "Provide privacy and security notices consistent with CUI rules",
        PARTIAL,
        (
            "With the console on, the consent text and the marking come from the "
            "site's signed settings and are served before login. A card session "
            "opens only for a request that carries the SHA-256 of that text, "
            "which the kernel checks against its own copy, and with no banner "
            "set no session opens; a test-login session carries none"
        ),
        (
            "The text is the organization's. The kernel cannot tell that the text was "
            "shown or read: the hash is served to any client before login. The "
            "command line shows no notice, and the pages "
            "shipped are a placeholder that shows the text as plain text. The "
            "console is off unless a signed change turns it on"
        ),
        "CONSOLE_API.md, CONSOLE_PROCESS.md, CHANGE_REQUESTS.md",
        [
            "test_console_api.py::test_no_banner_means_no_session",
            "test_console_api.py::test_a_banner_hash_that_is_not_the_banners_is_a_bad_request",
            "test_console_web.py::test_a_login_with_another_banner_hash_is_a_bad_request",
            "test_console_web.py::test_a_page_of_the_ui_and_the_banner_need_no_session",
        ],
    ),
    (
        "3.1.10",
        "Use session lock with pattern-hiding displays to prevent access after inactivity",
        PARTIAL,
        (
            "With the console on, a session that has had no user action for the "
            "idle limit (300 seconds unless the signed settings give 30 to 900) "
            "ends in the kernel, and its cookie opens nothing after that: the "
            "operator logs in again with the card. A background refresh does not "
            "count as activity"
        ),
        (
            "The console ends the session and has no lock: it hides no display, and "
            "the page keeps what it showed on screen after the session ends (the "
            "shipped placeholder neither polls nor clears it). The console cannot "
            "see whether a card is still in its reader. The screen lock of the host and the "
            "browser is the organization's. The command line has no session to lock"
        ),
        "CONSOLE_API.md, CONSOLE_PROCESS.md",
        [
            "test_console_api.py::test_the_idle_time_ends_a_session_and_records_idle",
            "test_console_api.py::test_a_poll_does_not_reset_the_idle_time_and_a_user_action_does",
            "test_console_sessions.py::test_a_session_ends_at_its_idle_time_exactly",
            "test_console_web.py::test_idle_limits_count_only_user_actions_and_a_connection_is_closed_after_a_minute",
        ],
    ),
    (
        "3.1.11",
        "Terminate a user session automatically after a defined condition",
        PARTIAL,
        (
            "With the console on, a session ends in the kernel at its idle limit, at "
            "its absolute lifetime (8 hours unless the signed settings give 5 "
            "minutes to 24 hours), at logout, when the certificate on its "
            "connection changes, when its operator's role, pinning or card proof is "
            "removed, when the certificate is revoked or its CRL goes stale, and "
            "when the kernel or the console stops. Each end is recorded with its "
            "reason, and a lower limit applies to a session already open"
        ),
        (
            "Only a console session ends this way: the command line has no session "
            "and asks for the card and PIN again for each gated command. The "
            "conditions are the signed settings' and the organization chooses them; "
            "a longer idle time or lifetime needs two persons to set. A role removed "
            "is seen at the session's next call. The sessions of a console that is "
            "killed end at the kernel's next hello from its replacement or at "
            "their idle limit"
        ),
        "CONSOLE_API.md, CONSOLE_PROCESS.md, CHANGE_REQUESTS.md",
        [
            "test_console_api.py::test_the_idle_time_ends_a_session_and_records_idle",
            "test_console_api.py::test_the_absolute_lifetime_ends_a_session",
            "test_console_api.py::test_a_lower_idle_setting_applies_to_a_session_that_is_open",
            "test_console_api.py::test_role_removal_ends_the_session_at_its_next_call",
            "test_console_api.py::test_a_revoked_certificate_is_refused_and_ends_its_session_at_the_next_call",
            "test_console_web.py::test_a_cookie_replayed_on_another_certificate_ends_the_session",
            "test_console_process.py::test_a_signal_ends_the_sessions_in_the_kernel_and_writes_the_exit_line",
        ],
    ),
    (
        "3.1.12",
        "Monitor and control remote access sessions",
        PARTIAL,
        (
            "With the console on, each session open is recorded with the operator, "
            "the certificate's SHA-256, the source address and the TLS version the "
            "console reported, and each close with its reason; an `admin` lists "
            "the open sessions (user, source, opened, last call, factor). The signed allowlist limits the sources, and a cap "
            "limits the sessions of one operator and in all"
        ),
        (
            "The source and the TLS version are what the console process reports, "
            "which the kernel cannot check, and no cipher is recorded; behind an SSH tunnel every source is 127.0.0.1. No "
            "console method ends another operator's session; sessions end at their "
            "limits and when an operator's role, pinning or trust ends. The kernel "
            "as shipped applies only a loopback bind: a bind off loopback fails its "
            "policy test until a check of the named interface is installed. Remote "
            "access by other means (SSH, the host's services) is not seen"
        ),
        "CONSOLE_API.md, CONSOLE_PROCESS.md, CHANGE_REQUESTS.md",
        [
            "test_console_web.py::test_each_session_open_and_close_is_recorded_with_the_source_the_console_saw",
            "test_console_api.py::test_an_operator_who_is_not_admin_cannot_list_sessions_and_an_admin_can",
            "test_console_api.py::test_a_source_in_the_allowlist_is_served_and_one_outside_is_not",
            "test_console_api.py::test_the_caps_per_operator_and_in_all_are_the_settings",
            "test_change_requests.py::test_a_bind_off_loopback_fails_until_an_interface_check_is_installed",
        ],
    ),
    (
        "3.1.13",
        "Employ cryptographic mechanisms to protect the confidentiality of remote access sessions",
        PARTIAL,
        (
            "With the console on, the browser's channel is TLS 1.3 only, with "
            "TLS_AES_256_GCM_SHA384 or TLS_AES_128_GCM_SHA256, a client certificate "
            "required (a test login excepted, next column) and CRLs checked. A "
            "TLS 1.2 client and a ChaCha20-only client get no page, nor, outside a "
            "test login, a client with no certificate, and each finished "
            "handshake is checked again for the protocol and suite before a request "
            "is read. The listener serves nothing in the clear"
        ),
        (
            "Not in a validated module as shipped (3.13.11): the console process "
            "uses the OpenSSL it finds, and with `NGARI_FIPS=1` it starts only on "
            "system libraries that are restricted to a FIPS provider, which shows a "
            "restriction on the library and not a certificate for it. The key exchange group is "
            "excluded by the OpenSSL configuration file and not checked after each "
            "handshake. A tunnel or other path to the console is the "
            "organization's. While a signed test login is on with a loopback bind, the handshake may finish with no client certificate, and a test session's cookie is bound to no certificate: a bearer value for any connection that presents none. Posture's `console_test_login` fails meanwhile (3.5.2)"
        ),
        "CONSOLE_PROCESS.md, FIPS.md",
        [
            "test_console_tls.py::test_a_tls_13_handshake_with_a_client_certificate_succeeds",
            "test_console_tls.py::test_a_tls_12_client_is_refused_and_no_request_is_counted",
            "test_console_tls.py::test_a_client_offering_only_chacha20_gets_no_answer",
            "test_console_unit.py::test_only_tls_13_with_an_aes_gcm_suite_passes_the_check_after_a_handshake",
            "test_console_unit.py::test_the_openssl_configuration_names_tls_13_and_the_two_aes_gcm_suites_only",
            "test_console_fips.py::test_a_tls_12_client_and_a_chacha20_client_fail_under_fips",
        ],
    ),
    (
        "3.1.15",
        "Authorize remote execution of privileged commands and remote access to security-relevant information",
        PARTIAL,
        (
            "With the console on, no console method executes a privileged command: "
            "none changes settings, roles, trust or agents, takes a signature or "
            "confirms a change, and the console's process cannot open the store. "
            "Reading security-relevant information (the audit log, the posture "
            "report, the people, the settings) needs a console role, starting an "
            "audit verification or a posture run needs the operator role, and "
            "listing the open sessions needs `admin`. A posture run takes the "
            "kernel's own start entry by its hash, and a hash not in the log "
            "reads as unverified"
        ),
        (
            "The kernel cannot see the TLS handshake. A console process that is "
            "taken over can open a session as any enrolled operator with a console "
            "role whose certificate it holds, and read what that operator's role "
            "reads, until the certificate is revoked or the role removed. Which "
            "operators hold a console role is the organization's. The command line, "
            "which does execute the privileged commands, is local, and remote "
            "execution over SSH is the host's"
        ),
        "CONSOLE_API.md, CONSOLE_PROCESS.md",
        [
            "test_console_api.py::test_no_console_method_takes_a_signature_or_confirms",
            "test_console_api.py::test_the_phase_one_table_has_no_method_that_changes_governed_state",
            "test_console_api.py::test_a_forged_session_cannot_change_settings_roles_or_trust",
            "test_console_api.py::test_every_console_method_names_its_least_role",
            "test_console_api.py::test_an_operator_with_no_console_role_cannot_open_a_session",
            "test_console_api.py::test_the_consoles_posture_run_reads_the_kernels_start_record",
            "test_console_api.py::test_a_start_entry_that_is_not_in_the_log_is_unverified",
            "test_console_api.py::test_an_entry_between_the_start_and_the_kernels_own_record_is_not_taken",
        ],
    ),
    (
        "3.1.19",
        "Encrypt CUI on mobile devices and mobile computing platforms",
        PARTIAL,
        (
            "Where the kernel runs on a mobile device or platform, for what it "
            "stores: records stored through the data plane are encrypted. With the "
            "`tpm2` provider a copy of the data directory does not decrypt on another "
            "machine. Agent state is encrypted with `NGARI_ENCRYPT_STATE=1`"
        ),
        (
            "Control of mobile devices themselves, and disk encryption of the device. "
            "The cryptography does not run in a validated module as shipped (3.13.11). "
            "Agent state is plaintext by default"
        ),
        "KEY_PROVIDERS.md, AGENT_STATE.md",
        [
            "test_security_claims.py::test_data_at_rest_is_a_fernet_token",
            "test_tpm.py::test_a_key_sealed_by_another_tpm_does_not_unseal",
            "test_state_encryption.py::test_with_the_setting_on_nothing_under_agents_is_readable",
        ],
    ),
    (
        "3.1.20",
        "Verify and limit connections to external systems",
        IMPLEMENTED,
        (
            "For the kernel's own connections: with air-gap mode on, only an inference "
            "engine and an audit export receiver, both on loopback, are reached. An address changed after start, a redirect "
            "and an environment proxy are refused"
        ),
        "Connections the host or the inference engine makes",
        "AIR_GAP.md",
        [
            "test_air_gap.py::test_a_base_url_changed_after_construction_is_still_refused",
            "test_air_gap.py::test_environment_proxies_never_carry_a_loopback_call",
            "test_air_gap.py::test_a_redirect_off_loopback_is_never_followed",
        ],
    ),
    (
        "3.3.1",
        "Create and retain audit logs",
        PARTIAL,
        (
            "Kernel start and stop, agent registration, tasks, published events, key "
            "operations, operator checks, role changes, signatures and agent "
            "sponsorship are written to the audit log, each as an entry of its own. "
            "With the console on, each session open and close, each audit "
            "verification and each evidence export is an entry of its own, as is "
            "each applied, reverted or refused change of its settings; refusals "
            "and reads are counted and written once a minute. The retention sweep "
            "removes only message files, and the log still verifies after it. The "
            "end of a task held with no trip (`held_task_ended`), each refusal of "
            "one (`held_task_end_refused`) and a hold set when the task file loads "
            "(`task_state_changed`) are entries of their own. A refusal of a "
            "suspended or paused agent's run, call or model request, or of one "
            "whose delegator is stopped, is an `agent_denied` entry with its "
            "reason, and a repeat of it is counted and not written again"
        ),
        (
            "Events of the host and the application. Copies kept off the machine. "
            "Console refusals are written folded by reason, source and fingerprint "
            "and reads as one entry for each session each minute with a count, at "
            "most 256 kinds in a window, so a single refusal or read is not a "
            "single entry, and a kernel that is killed loses the console counts "
            "of the last minute. While a console entry cannot be written the "
            "console's reads are refused. A repeated refusal of a stopped agent is "
            "folded in the same way, so a single refusal is not always a single "
            "entry"
        ),
        "AUDIT_LOG.md, RETENTION.md, CONSOLE_API.md, RUNAWAY.md",
        [
            "test_kernel_audit.py::test_each_api_call_writes_one_keyed_entry",
            "test_kernel_audit.py::test_start_and_stop_are_recorded_in_order",
            "test_keys_audit.py::test_a_migration_is_recorded_once",
            "test_retention.py::test_nothing_but_message_files_is_touched",
            "test_retention.py::test_unset_keeps_21_years_and_removes_what_is_older",
            "test_console_web.py::test_each_session_open_and_close_is_recorded_with_the_source_the_console_saw",
            "test_console_api.py::test_reads_fold_into_one_entry_per_session_per_minute",
            "test_console_api.py::test_a_failed_flush_refuses_the_next_reads",
            "test_held_task_end.py::test_end_held_files_the_end_and_the_kernel_ends_the_task",
            "test_held_task_end.py::test_a_hold_whose_first_save_fails_is_recorded_once_and_not_at_a_later_save",
            "test_console_api.py::test_evidence_is_recorded_with_the_hash_of_what_was_returned",
            "test_console_settings.py::test_a_version_is_backed_by_its_audit_entry_and_hash",
        ],
    ),
    (
        "3.3.2",
        "Trace actions to the individual user",
        PARTIAL,
        (
            "A gated command and a signature are recorded under the named operator "
            "whose card passed, and one card cannot sign as another operator. What "
            "an agent does is recorded under the agent and the user id of the "
            "operator who sponsors it. A console session is recorded under the "
            "operator the kernel finds for the certificate's SHA-256, which the "
            "kernel computes itself, never under a name the console gives. The "
            "end of a held task is recorded under the operator whose card signed "
            "it, with the card's fingerprint, and a refusal of a stopped agent's "
            "call or of its delegator's is recorded under the agent and its "
            "sponsor, or under the kernel when the agent is not registered"
        ),
        (
            "With the gate off the actor is not a person. An agent is named by its "
            "caller, not authenticated, and a call that names none is recorded as "
            "the kernel's. The kernel cannot see the TLS handshake. A console "
            "process that is taken over can open a session as any enrolled operator "
            "with a console role whose certificate it holds, and read what that "
            "operator's role reads, until the certificate is revoked or the role "
            "removed. A test login (3.5.2) records the operator it names and that "
            "the factor was a PIN"
        ),
        "PIV_CAC.md, AUDIT_LOG.md, CONSOLE_API.md",
        [
            "test_operator_identity.py::test_the_gate_records_the_named_operator_as_the_actor",
            "test_held_task_end.py::test_end_held_files_the_end_and_the_kernel_ends_the_task",
            "test_agent_suspension.py::test_the_refusal_for_a_delegator_names_it_and_the_way_back",
            "test_agent_delegation.py::test_an_unregistered_agents_refusal_is_recorded_under_the_kernel_while_one_acts",
            "test_esignatures.py::test_a_card_cannot_sign_as_another_operator",
            "test_agent_attribution.py::test_a_task_an_agent_creates_is_recorded_under_it_and_its_sponsor",
            "test_agent_attribution.py::test_a_tasks_state_changes_are_recorded_under_the_agent_it_belongs_to",
            "test_console_api.py::test_a_session_is_made_from_an_enrolled_certificate_and_recorded",
            "test_console_api.py::test_a_certificate_is_checked_by_its_own_hash_not_by_what_the_console_says",
            "test_console_sessions.py::test_the_user_a_session_was_opened_for_is_held_to",
            "test_console_test_login.py::test_every_entry_a_test_session_causes_says_pin_only",
        ],
    ),
    (
        "3.3.4",
        "Alert when audit logging fails",
        PARTIAL,
        (
            "An audit entry that cannot be written is reported: the call raises, or "
            "the command says the change was made and its record was not. Each "
            "failure is counted; while entries are missing the compliance report "
            "shows the count and `audit verify` fails, and the next start writes "
            "the gap into the log. The kernel does not start on a log it cannot "
            "write. The gateway stops taking agent calls at the first of its "
            "entries the log does not take, and records the stop, how many end "
            "entries were not written and up to 32 of their request ids once the "
            "log takes entries again"
        ),
        (
            "No alert is sent anywhere. Watching the report or the check. A kernel "
            "killed, or a gateway stopped, while the log refuses entries leaves no "
            "record of the stop; posture does not see it"
        ),
        "AUDIT_LOG.md",
        [
            "test_kernel_audit.py::test_a_failed_append_reaches_the_caller_but_not_the_chain",
            "test_operator_roles.py::test_an_audit_log_that_cannot_be_written_is_reported",
            "test_audit_failures.py::test_a_failed_append_reaches_the_caller_and_is_counted",
            "test_audit_failures.py::test_audit_verify_and_anchor_fail_while_entries_are_missing",
            "test_audit_failures.py::test_the_next_keyed_append_records_the_gap_before_its_own_entry",
            "test_audit_failures.py::test_a_data_plane_does_not_start_on_a_log_it_cannot_write",
            "test_gateway_service.py::test_an_entry_the_kernel_cannot_write_stops_the_service_and_a_probe_resumes_it",
            "test_gateway_service.py::test_a_connection_while_stopped_is_a_503_at_admission_and_costs_nothing",
            "test_gateway_service.py::test_a_probe_that_fails_keeps_the_stop_logs_nothing_and_is_due_at_doubled_intervals",
            "test_gateway_proxy.py::test_a_call_whose_end_entry_fails_stops_the_gateway_until_a_probe_writes_the_entry",
            "test_gateway_proxy.py::test_a_call_under_way_runs_to_its_end_while_the_gateway_is_stopped",
            "test_gateway_proxy.py::test_a_request_admitted_before_the_stop_is_refused_at_its_start_entry",
        ],
    ),
    (
        "3.3.6",
        "Audit reduction and report generation",
        IMPLEMENTED,
        (
            "`audit show` prints verified entries selected by action, actor and date, "
            "readably or as stored JSON"
        ),
        "Analysis across systems",
        "AUDIT_LOG.md",
        [
            "test_audit_show.py::test_filters_by_action_and_actor",
            "test_audit_show.py::test_json_gives_the_entries_exactly_as_stored",
            "test_audit_show.py::test_a_verified_log_is_shown_in_readable_form",
        ],
    ),
    (
        "3.3.8",
        "Protect audit information and audit tools",
        PARTIAL,
        (
            "Each entry holds the previous entry's hash and an HMAC under a key "
            "derived from the master key, and `audit verify` names the first entry "
            "that fails. The log is owner-only. An anchor kept off the machine "
            "exposes entries removed from the end, and with the `tpm2` key provider "
            "the kernel signs checkpoints with a TPM-held node key, on a schedule "
            "and at stop. Without a TPM a named operator's card signs an anchor. The "
            "console reads the log only through the kernel's audit page, and its "
            "process cannot open the store"
        ),
        (
            "Entries from the `keys`, `records` and `agents` commands carry no MAC "
            "until the next kernel start. Checkpoints are copied off the machine by "
            "hand; without a TPM an anchor is signed only when an operator's card "
            "signs it. The holder "
            "of the master key can rewrite the log. The file is append-only only "
            "where an administrator sets the flag (`chattr +a`), which the "
            "compliance report shows. A console operator with the viewer role reads "
            "the entries the page returns, which is not a verification of the "
            "chain"
        ),
        "AUDIT_LOG.md, CONSOLE_API.md",
        [
            "test_audit_keyed.py::test_an_edit_with_a_rebuilt_chain_is_caught_by_the_mac",
            "test_data_plane.py::test_deleted_middle_entry_detected",
            "test_data_plane.py::test_reordered_entries_detected",
            "test_audit_keyed.py::test_truncation_is_caught_by_the_anchor",
            "test_known_limitations.py::test_checkpoints_are_signed_only_by_a_tpm_and_some_entries_carry_no_mac",
            "test_audit_checkpoints.py::test_a_log_cut_short_fails_against_the_checkpoint",
            "test_audit_checkpoints.py::test_a_checkpoint_changed_after_signing_does_not_check",
            "test_audit_card_anchor.py::test_a_log_cut_short_fails_against_the_signed_anchor",
            "test_audit_append_only.py::test_an_append_only_log_cannot_be_changed_except_by_appending",
            "test_console_api.py::test_a_process_of_the_console_uid_cannot_open_the_store",
            "test_console_api.py::test_the_audit_page_is_bounded_and_filtered",
        ],
    ),
    (
        "3.3.9",
        "Limit management of audit logging to a subset of privileged users",
        PARTIAL,
        (
            "No setting turns the audit log off. The one audit command that writes, "
            "`audit adopt-legacy`, needs the operator's card when the gate is on "
            "and the `admin` role when roles are set, and its entry is recorded "
            "under that operator"
        ),
        (
            "With the gate off and no roles file, the command runs for anyone who "
            "can read the master key. The log file itself is protected by file "
            "ownership only"
        ),
        "AUDIT_LOG.md",
        [
            "test_audit_legacy.py::test_with_roles_an_admins_card_adopts_and_is_named",
            "test_audit_legacy.py::test_an_operator_without_admin_cannot_adopt",
            "test_audit_legacy.py::test_with_roles_and_the_gate_off_adopting_is_refused",
            "test_audit_legacy.py::test_reading_the_log_is_not_gated",
        ],
    ),
    (
        "3.4.1",
        "Baseline configurations and inventories",
        PARTIAL,
        (
            "The runtime dependencies are pinned by hash and listed in an SPDX 2.3 "
            "SBOM that a check regenerates and compares, and the wheel builds byte "
            "for byte the same from the same commit"
        ),
        "The baseline and inventory of each deployed system",
        "CI.md, RELEASING.md",
        [
            "test_sbom.py::test_committed_sbom_matches_fresh_generation",
            "test_sbom.py::test_requirements_fully_pinned_with_hashes",
            "test_release.py::test_wheel_build_is_reproducible",
        ],
    ),
    (
        "3.4.2",
        "Establish and enforce security configuration settings",
        PARTIAL,
        (
            "The defaults are the protective ones: air-gap mode on, the restricted "
            "seccomp profile, owner-only files. Every setting is documented with its "
            "default, and an unknown value for the operator gate fails closed. The "
            "console is off with no settings version. Its bind, allowlist, server "
            "certificate hash, trusted CAs, session limits and roles are signed "
            "settings that count only while the audit log holds the entry that made "
            "them, a value outside its range does not read, and a console whose "
            "listener differs from the signed bind stops"
        ),
        (
            "The operator gate and state encryption are opt-in. Host configuration. "
            "The console checks its certificate, key and UI files at start, its "
            "libraries when `NGARI_FIPS=1`, and the protocol and suite after each "
            "handshake; its OpenSSL configuration file is not checked, and no "
            "posture check reads any of them"
        ),
        "ARCHITECTURE.md, AIR_GAP.md, CHANGE_REQUESTS.md",
        [
            "test_air_gap.py::test_the_default_is_on_and_a_remote_endpoint_is_refused",
            "test_sandbox_boundary.py::test_the_restricted_profile_applies_by_default",
            "test_operator_auth.py::test_an_unknown_gate_mode_fails_closed",
            "test_docs.py::test_every_setting_is_documented_with_its_default",
            "test_console_settings.py::test_no_version_file_means_off",
            "test_console_settings.py::test_a_version_is_backed_by_its_audit_entry_and_hash",
            "test_console_settings.py::test_each_setting_takes_only_its_range",
            "test_console_process.py::test_a_listener_that_is_not_the_signed_bind_exits_3_before_serving",
        ],
    ),
    (
        "3.4.3",
        "Track, review, approve and log changes",
        PARTIAL,
        (
            "Changes to keys, pinned operators and roles are recorded in the audit "
            "log with the operator who made them. A change to the console's "
            "settings is a request that shows its diff and its tests to each signer, "
            "is signed with the operators' cards, is checked again by the kernel "
            "when it applies, is recorded with the SHA-256 of the version it made, "
            "and, where it could cut access, waits for a signed confirmation and "
            "reverts at its deadline"
        ),
        (
            "Change control for the software and the host. The change engine covers "
            "the console's settings only; a request is reviewed by the people who "
            "sign it, and whether the change was needed is the organization's"
        ),
        "AUDIT_LOG.md, PIV_CAC.md, CHANGE_REQUESTS.md",
        [
            "test_keys_audit.py::test_a_migration_is_recorded_once",
            "test_operator_roles.py::test_an_admin_passes_and_the_role_is_recorded",
            "test_change_requests.py::test_policy_tests_and_the_preview_run_again_at_apply",
            "test_change_confirm.py::test_an_unconfirmed_change_reverts_at_its_deadline",
            "test_console_settings.py::test_a_version_is_backed_by_its_audit_entry_and_hash",
        ],
    ),
    (
        "3.4.5",
        "Access restrictions for change",
        PARTIAL,
        (
            "With roles set, key migration, recovery export, restore, pinning an "
            "operator, changing roles and decrypting state need the `admin` role and "
            "the operator's card. A change to the console's access, sessions, trust "
            "or roles needs a requester who holds `admin`, and the kernel derives "
            "from the operations whether a second person and a confirm timer are "
            "needed and refuses a request that understates it. A settings version "
            "that no entry of the log backs (a change applied or an emergency "
            "disable) counts for nothing, and "
            "posture's `console_changes` fails on it"
        ),
        "Who may install or change the software itself",
        "PIV_CAC.md, CHANGE_REQUESTS.md",
        [
            "test_operator_roles.py::test_every_gated_key_command_needs_admin",
            "test_change_requests.py::test_a_requester_without_the_class_role_cannot_sign",
            "test_change_requests.py::test_a_request_with_lowered_danger_fields_is_refused_understated",
            "test_console_settings.py::test_the_kernel_derives_who_signs_and_whether_a_timer_applies",
            "test_console_settings.py::test_a_version_without_its_audit_entry_is_set_aside",
            "test_posture.py::test_a_version_file_with_no_entry_fails_console_changes",
        ],
    ),
    (
        "3.4.6",
        "Least functionality",
        PARTIAL,
        (
            "The kernel's process listens on no TCP or UDP port; its outbound "
            "connections are to an audit export receiver on loopback, and to an "
            "inference engine, on loopback only in air-gap mode. It runs no shell and loads or pulls "
            "no model on its own. Agent code gets a sandbox with a "
            "read-only root. The console, off unless a signed change enables it, is "
            "a separate process that takes the one listener systemd hands it, makes "
            "no other network socket and serves the routes its page lists and no "
            "other"
        ),
        (
            "The default seccomp filter is a denylist; the allowlist level is "
            "opt-in. Services of the host. With the console enabled the host has "
            "one more listening port (9443 on loopback by default) and a service "
            "that serves a browser; its units are installed and enabled by the "
            "organization. The listening port is open whenever the organization "
            "enables the socket unit, whatever the signed settings say; with them "
            "off the console serves nothing and posture's `console` check fails "
            "on the listener"
        ),
        "SECURITY.md, SANDBOX.md, CONSOLE_PROCESS.md",
        [
            "test_security_claims.py::test_the_kernel_offers_no_network_service",
            "test_security_claims.py::test_no_shell_anywhere",
            "test_security_claims.py::test_the_manager_never_loads_or_pulls_a_model",
            "test_sandbox_boundary.py::test_the_sandbox_root_is_read_only_and_the_sized_mounts_are_not",
            "test_console_unit.py::test_the_console_binds_and_listens_on_nothing_and_makes_no_socket_but_the_kernels",
            "test_posture.py::test_a_listener_on_the_signed_port_while_the_console_is_off_fails",
            "test_console_web.py::test_the_routes_are_exactly_the_listed_ones",
            "test_console_process.py::test_the_console_serves_only_a_listener_that_systemd_handed_it",
        ],
    ),
    (
        "3.4.7",
        "Restrict nonessential programs, functions, ports, protocols and services",
        PARTIAL,
        (
            "The kernel's process listens on no TCP or UDP port. Sandboxed code has "
            "no network interface, and the seccomp profiles refuse the system calls "
            "agent code has no use for. The allowlist level lets through only the "
            "calls it names and kills the process on any other. The console, when "
            "enabled, holds one listening port and speaks TLS 1.3 with HTTP/1.1 on "
            "it; the shipped units allow only 127.0.0.1 and deny the console "
            "process every address family but Unix sockets"
        ),
        (
            "The allowlist level is opt-in and has not run on aarch64 hardware; "
            "the default profile is a denylist. Host ports and services. The "
            "console's port is reachable by every local account, and any of them can "
            "keep operators out of it (`KNOWN_LIMITATIONS.md`). The port is open whenever the organization "
            "enables the socket unit, whatever the signed settings say; with them "
            "off the console serves nothing and posture's `console` check fails "
            "on the listener"
        ),
        "SANDBOX.md, CONSOLE_PROCESS.md, KNOWN_LIMITATIONS.md",
        [
            "test_seccomp_arch.py::test_dangerous_syscalls_are_refused_and_ordinary_ones_are_not",
            "test_seccomp_allowlist.py::test_every_number_gets_the_answer_the_list_gives",
            "test_seccomp_allowlist.py::test_a_call_that_is_not_listed_kills_the_run",
            "test_known_limitations.py::test_the_default_filter_is_a_denylist_of_the_documented_size",
            "test_security_claims.py::test_the_kernel_offers_no_network_service",
            "test_console_unit.py::test_the_listener_unit_binds_loopback_and_filters_sources",
            "test_posture.py::test_a_listener_on_the_signed_port_while_the_console_is_off_fails",
            "test_console_unit.py::test_the_service_unit_carries_every_filter_the_page_lists",
            "test_console_process.py::test_the_kernel_process_holds_no_tcp_or_udp_socket_while_the_console_listens",
        ],
    ),
    (
        "3.4.8",
        "Deny unauthorized software by exception, or permit only authorized software",
        PARTIAL,
        (
            "A model's tool calls are dispatched only for tools the caller declared, "
            "up to a fixed number. An agent is registered only when its manifest "
            "checks. With a signing key pinned, a model is used only when the signed "
            "manifest lists it with a matching digest and size"
        ),
        (
            "Any agent code handed to the sandbox runs. Model checking is off until a "
            "key is pinned, and it covers what the engine reports or a registered "
            "file, not the weights the engine loads"
        ),
        "AGENT_RUNTIME.md, AGENT_IDENTITY.md, MODEL_SIGNING.md",
        [
            "test_schema_check.py::test_undeclared_tools_count_toward_the_stop",
            "test_agent_sponsorship.py::test_a_manifest_for_another_agent_type_is_refused",
            "test_model_signing.py::test_an_unlisted_model_is_refused",
            "test_known_limitations.py::test_model_checks_stop_at_what_the_kernel_can_see",
            "test_agent_permissions.py::test_a_queued_task_does_not_run_once_its_agents_sponsorship_ended",
        ],
    ),
    (
        "3.5.1",
        "Identify users, processes acting for users, and devices",
        PARTIAL,
        (
            "Operators are named: one operator file per user id and one name per "
            "certificate. An agent's manifest names the agent and its sponsor, and "
            "the registration entry in the audit log records both. A console "
            "session opens only for a pinned, named operator, and once a console "
            "version exists a new identity counts for console sessions and "
            "console change signatures only with a record signed by two admins of "
            "different persons"
        ),
        (
            "A node has an identity only with the `tpm2` key provider (the SHA-256 "
            "of its TPM-held signing key, named in each audit checkpoint); audit "
            "entries do not name the machine, and no other device is identified. "
            "The command line's gate does not check the two-admin record, so an "
            "identity that root writes by hand passes it. The person behind an "
            "identity is what whoever pins asserts, and the console's browser is "
            "not identified apart from the certificate it presents"
        ),
        "PIV_CAC.md, AGENT_IDENTITY.md, AUDIT_LOG.md, CHANGE_REQUESTS.md",
        [
            "test_operator_identity.py::test_only_one_file_can_name_a_user",
            "test_operator_identity.py::test_two_files_naming_one_certificate_fail_closed",
            "test_agent_manifests.py::test_a_sponsored_agent_checks_and_is_recorded",
            "test_agent_sponsorship.py::test_a_sponsored_agent_is_registered_and_the_entry_names_its_sponsor",
            "test_console_api.py::test_an_enrolled_but_unnamed_certificate_is_refused",
            "test_pinning_records.py::test_two_admins_pin_an_operator_and_the_kernel_accepts_the_record",
            "test_pinning_records.py::test_an_identity_copied_in_by_hand_counts_for_nothing",
        ],
    ),
    (
        "3.5.2",
        "Authenticate users, processes and devices before access",
        PARTIAL,
        (
            "An operator is authenticated by a signature from their card over a fresh "
            "challenge, checked against the pinned certificate and its dates. With "
            "the console on, the operator's card certificate is authenticated in "
            "the TLS 1.3 handshake, and the kernel then checks that the certificate "
            "is pinned and named, in date with an accepted key, chains to a CA the "
            "signed settings trust and is on no held CRL, that every CRL is fresh, "
            "that the log shows the card proved to hold its key, and that the "
            "operator holds a console role. A test login, which only a signed change "
            "can turn on, loopback only and for at most 24 hours, admits one named "
            "operator to a read-only session on a PIN alone: that is a weaker factor "
            "than the card, and the posture check `console_test_login` fails while "
            "it is on. The commands that lift a stop or end a held task, "
            "`agents resume`, `release` and `end-held`, take that card signature "
            "over the agent, trip or task they name before they file anything"
        ),
        (
            "Opt-in, and tested with a software token, not yet a physical card. "
            "Agents and devices are not authenticated. The kernel cannot see the "
            "TLS handshake. A console process that is taken over can open a session "
            "as any enrolled operator with a console role whose certificate it "
            "holds, and read what that operator's role reads, until the certificate "
            "is revoked or the role removed. The console tests use certificates "
            "made by a test authority and a browser driven through a proxy, not a "
            "card. The shipped pages are a placeholder"
        ),
        "PIV_CAC.md, CONSOLE_API.md, CONSOLE_TRUST.md",
        [
            "test_operator_auth.py::test_a_pinned_card_signs_for_the_command",
            "test_operator_auth.py::test_a_copied_certificate_without_its_key_is_refused",
            "test_operator_auth.py::test_an_expired_certificate_is_refused",
            "test_console_tls.py::test_a_client_with_no_certificate_reaches_no_route",
            "test_console_tls.py::test_a_revoked_certificate_reaches_no_route_and_a_valid_one_still_does",
            "test_console_trust.py::test_a_certificate_that_chains_to_the_bundle_and_is_not_revoked_is_accepted",
            "test_console_trust.py::test_a_revoked_certificate_is_refused_even_when_the_crl_is_stale",
            "test_console_trust.py::test_a_crl_past_next_update_refuses_every_session",
            "test_console_api.py::test_an_enrolment_with_no_possession_on_record_cannot_open_a_session",
            "test_held_task_end.py::test_a_hold_that_changes_while_the_card_signs_files_nothing",
            "test_console_test_login.py::test_a_test_session_holds_viewer_only",
            "test_console_test_login.py::test_every_entry_a_test_session_causes_says_pin_only",
        ],
    ),
    (
        "3.5.3",
        "Multifactor authentication",
        PARTIAL,
        (
            "With the gate on, every gated command and every signature needs the "
            "card, which holds the private key, and its PIN. With the console on, "
            "a login needs the client certificate whose private key the card holds"
        ),
        (
            "The gate is off by default (`NGARI_OPERATOR_AUTH=card` turns it on). It "
            "is tested with a software token, not yet a physical card. The PIN can "
            "come from a file given with `--pin-file`, so the second factor is then "
            "what holds that file. Logons to the host and the network. The console "
            "sees the certificate and not the PIN: the card's PIN is asked by the "
            "browser's card software, and the kernel does not check that it was "
            "used. The console's test login is one factor, a PIN with no card"
        ),
        "PIV_CAC.md, ESIGNATURES.md, CONSOLE_API.md",
        [
            "test_esignatures.py::test_each_signature_needs_the_card_and_pin",
            "test_operator_auth.py::test_the_gate_with_no_pin_source_fails_closed",
            "test_operator_auth.py::test_a_copied_certificate_without_its_key_is_refused",
            "test_console_tls.py::test_a_tls_13_handshake_with_a_client_certificate_succeeds",
            "test_console_test_login.py::test_a_test_session_holds_viewer_only",
        ],
    ),
    (
        "3.5.4",
        "Replay-resistant authentication",
        PARTIAL,
        (
            "With the gate on, each check signs a fresh random challenge bound to the "
            "command, the data directory and the certificate, so a captured signature "
            "does not pass again or for another command. With the console on, every "
            "connection presents the client certificate again (a test login "
            "excepted, next column), so the card signs a "
            "fresh handshake each time, no session ticket is issued and a saved "
            "session is not resumed; the session cookie is 32 random bytes that "
            "only a connection with the same certificate can use, and each POST "
            "carries a token of the session"
        ),
        (
            "The gate is off by default and tested with a software token. For "
            "authentication to the host and the network, the requirement is the "
            "organization's. A session cookie is a bearer value for a connection "
            "that presents the same certificate until the session ends, and the "
            "test login's PIN is typed over TLS and replay-resistant only through "
            "it. While a signed test login is on with a loopback bind, the handshake may finish with no client certificate, and a test session's cookie is bound to no certificate: a bearer value for any connection that presents none. Posture's `console_test_login` fails meanwhile (3.5.2)"
        ),
        "PIV_CAC.md, CONSOLE_PROCESS.md",
        [
            "test_operator_auth.py::test_every_check_signs_a_fresh_challenge",
            "test_operator_auth.py::test_a_signature_is_bound_to_its_command_and_store",
            "test_console_tls.py::test_no_session_ticket_is_issued_and_a_saved_session_is_not_resumed",
            "test_console_web.py::test_a_cookie_replayed_on_another_certificate_ends_the_session",
            "test_console_web.py::test_a_made_up_cookie_and_a_cookie_after_logout_are_refused",
            "test_console_web.py::test_a_post_that_fails_a_cross_site_rule_changes_nothing",
        ],
    ),
    (
        "3.5.5",
        "Prevent reuse of identifiers",
        PARTIAL,
        (
            "While a user id is pinned to a certificate it cannot be given to another, "
            "a pinned certificate cannot be named twice, and a new operator does not "
            "inherit roles left on a user id"
        ),
        (
            "The tests show refusal only while the id or certificate is pinned; "
            "nothing shows an id held back after its operator file is removed, or "
            "for a defined period. Identifiers of host accounts"
        ),
        "PIV_CAC.md",
        [
            "test_operator_identity.py::test_a_user_id_in_use_is_refused",
            "test_operator_identity.py::test_a_named_certificate_cannot_be_named_again",
            "test_operator_roles.py::test_a_new_operator_does_not_inherit_roles_left_on_their_user_id",
        ],
    ),
    (
        "3.5.6",
        "Disable identifiers after a period of inactivity",
        PARTIAL,
        (
            "With `NGARI_OPERATOR_IDLE_DAYS` set, an operator the audit log has not "
            "seen for that many days is refused at the gate, for signatures and "
            "for sponsorship until an administrator reactivates them. An agent's "
            "manifest is refused when it spans more than 366 days, and checks only "
            "between its dates"
        ),
        (
            "The idle limit is unset by default, so no operator is disabled until it "
            "is set; choosing it is the organization's. The times come from the "
            "audit log as read"
        ),
        "AGENT_IDENTITY.md, PIV_CAC.md",
        [
            "test_agent_manifests.py::test_a_manifest_checks_only_within_its_dates",
            "test_agent_manifests.py::test_a_sponsorship_lasts_at_most_the_maximum_days",
            "test_operator_idle.py::test_an_idle_operator_is_refused_and_recorded_before_the_pin_is_used",
            "test_operator_idle.py::test_each_use_starts_the_idle_time_again",
            "test_operator_idle.py::test_an_administrator_reactivates_an_idle_operator",
            "test_operator_idle.py::test_an_idle_operator_cannot_sign_a_record",
        ],
    ),
    (
        "3.5.7",
        "Enforce a minimum password complexity and change of characters when new passwords are created",
        PARTIAL,
        (
            "The kernel sets a length only: a store passphrase for the passphrase "
            "provider and a recovery bundle's passphrase must be at least 12 "
            "characters, and a shorter one is refused. The console's test-login PIN "
            "is made by the kernel, not chosen (16 symbols from 32, 80 bits), lasts "
            "at most 24 hours and locks after 3 wrong tries in 15 minutes. At a "
            "terminal a fresh `keys restore` asks for the new store passphrase twice, "
            "as `keys rotate --kek` does, or takes the file `NGARI_PASSPHRASE_FILE` "
            "names (`keys rotate --kek` takes `--new-passphrase-file`), and holds it "
            "to the same length; running a cut-short restore again over a keystore "
            "that already opens asks once, for the current passphrase"
        ),
        (
            "No rule of complexity and none on the change of characters. A card's "
            "PIN policy is its issuer's, and the kernel hands a card PIN to the "
            "card and keeps none"
        ),
        "KEY_PROVIDERS.md, CHANGE_REQUESTS.md",
        [
            "test_passphrase_provider.py::test_a_passphrase_under_twelve_characters_is_refused",
            "test_passphrase_provider.py::test_at_a_terminal_a_restore_asks_for_a_new_store_passphrase",
            "test_recovery.py::test_a_short_passphrase_is_refused",
            "test_console_test_login.py::test_the_command_makes_the_pin_shows_it_once_and_keeps_it_nowhere",
            "test_console_test_login.py::test_three_failures_lock_until_a_new_enable",
        ],
    ),
    (
        "3.5.10",
        "Store and transmit only cryptographically protected passwords",
        PARTIAL,
        (
            "The kernel writes no password or PIN. A PIN reaches the card tool "
            "through the environment, never the command line, a log line or the "
            "audit log. A recovery passphrase and a store passphrase each derive "
            "a key with PBKDF2-HMAC-SHA256 and are not kept; only the salt is. A "
            "store passphrase is never read from an environment variable, and "
            "a passphrase or PIN file is read only when it is owner-only and "
            "belongs to the user the kernel runs as. The console's test-login PIN is "
            "kept only as a PBKDF2-HMAC-SHA256 verifier with 600,000 iterations and "
            "a 16-byte salt"
        ),
        (
            "A PIN file (`--pin-file`) and the store passphrase file "
            "(`NGARI_PASSPHRASE_FILE`) hold the secret in plaintext, owner-only, where "
            "the operator puts them; the kernel reads them and does not protect them "
            "cryptographically. The `passphrase` provider cannot start unattended "
            "without such a file. The test-login PIN is shown once on a terminal and "
            "typed into a browser over TLS and passed in the clear over the local "
            "Unix socket from the console process to the kernel. Password stores "
            "of the host"
        ),
        "PIV_CAC.md, KEY_PROVIDERS.md",
        [
            "test_operator_auth.py::test_the_pin_never_reaches_argv",
            "test_operator_auth.py::test_a_tool_that_echoes_the_pin_does_not_leak_it",
            "test_recovery.py::test_a_bundle_holds_neither_key_nor_passphrase",
            "test_recovery.py::test_a_passphrase_or_pin_file_others_can_reach_is_refused",
            "test_passphrase_provider.py::test_the_first_start_makes_a_keystore_and_a_salt_and_no_key_is_on_disk",
            "test_console_test_login.py::test_the_pin_is_kept_as_pbkdf2_sha256_600000_with_a_16_byte_salt",
            "test_console_test_login.py::test_the_module_uses_no_scrypt_or_argon_and_keeps_no_pin",
        ],
    ),
    (
        "3.5.11",
        "Obscure feedback of authentication information",
        PARTIAL,
        (
            "Output from a card tool that echoes the PIN is not passed on, and a "
            "refusal names its reason without the PIN"
        ),
        "Prompts of the host and the card middleware",
        "PIV_CAC.md",
        ["test_operator_auth.py::test_a_tool_that_echoes_the_pin_does_not_leak_it"],
    ),
    (
        "3.8.9",
        "Protect the confidentiality of backup CUI",
        PARTIAL,
        (
            "A copy of the data directory holds stored records encrypted. Under the "
            "`tpm2` provider the copy does not decrypt without the TPM or the "
            "recovery bundle, which is itself encrypted under a passphrase"
        ),
        (
            "Under the default `file` provider the key is in the copy. Where backups "
            "are kept and who can reach them"
        ),
        "KEY_PROVIDERS.md",
        [
            "test_tpm.py::test_a_key_sealed_by_another_tpm_does_not_unseal",
            "test_recovery.py::test_a_bundle_opens_with_its_passphrase_only",
            "test_known_limitations.py::test_the_default_key_is_a_plaintext_file",
        ],
    ),
    (
        "3.11.2",
        "Scan for vulnerabilities",
        PARTIAL,
        (
            "For the kernel's own code and dependencies: pip-audit against the locks, "
            "bandit and the SBOM check run in CI"
        ),
        "Scanning deployed systems",
        "CI.md, THREAT_MODEL.md",
        [
            "test_threat_model_claims.py::test_the_supply_chain_checks_t6_names_run_in_ci"
        ],
    ),
    (
        "3.13.1",
        "Monitor, control and protect communications at system boundaries",
        PARTIAL,
        (
            "At the kernel's own boundary: its process listens on no TCP or UDP port, "
            "and in air-gap mode outbound calls go to loopback only. "
            "The compliance report gives interface counters measured from `/proc/net/dev`. With "
            "the console on, its one listener checks each connection before it reads "
            "a TLS byte: the source against the signed allowlist (loopback alone "
            "when it is empty), at most 16 open and 20 new in 10 seconds for a "
            "source, 32 handshakes pending and 64 connections open. Then a TLS 1.3 "
            "handshake with a client certificate (a test login excepted, 3.5.4), "
            "and then the host, origin, size "
            "and time rules of each request"
        ),
        (
            "Firewalls and monitoring at the network boundary. The console's gate "
            "counts every operator behind one source (an SSH tunnel is one source) "
            "together, and a local account or an allowed host can fill the "
            "pending-handshake budget and keep operators out (`KNOWN_LIMITATIONS.md`)"
        ),
        "AIR_GAP.md, SECURITY.md, CONSOLE_PROCESS.md, KNOWN_LIMITATIONS.md",
        [
            "test_security_claims.py::test_the_kernel_offers_no_network_service",
            "test_air_gap.py::test_everything_else_is_refused",
            "test_security_claims.py::test_air_gap_is_measured_from_proc_net_dev",
            "test_console_web.py::test_a_source_outside_the_signed_allowlist_is_cut_off_before_any_request",
            "test_console_web.py::test_the_console_holds_at_most_64_connections",
            "test_console_web.py::test_a_source_holds_at_most_16_connections_whatever_the_total",
            "test_console_process.py::test_pending_handshakes_are_capped_across_sources",
        ],
    ),
    (
        "3.13.3",
        "Separate user functionality from system management functionality",
        PARTIAL,
        (
            "Management functions are separate commands (`keys`, `audit`, `state`, "
            "`records`, `agents`), gated by card and role when roles are set. Agent "
            "code runs as another user in its own namespaces"
        ),
        "The Python API does not separate user calls from management calls",
        "PIV_CAC.md, SANDBOX.md",
        [
            "test_operator_roles.py::test_every_gated_key_command_needs_admin",
            "test_security_claims.py::test_sandbox_runs_as_nobody_with_no_network",
        ],
    ),
    (
        "3.13.4",
        "Prevent unauthorized transfer of information through shared resources",
        PARTIAL,
        (
            "Each sandboxed run has its own PID, IPC and mount namespaces and private "
            "temporary file systems that end with the run. An agent reads only the "
            "topics its manifest lets it subscribe to and the stored data under "
            "its own key prefixes"
        ),
        "Agents share the registry",
        "SANDBOX.md",
        [
            "test_sandbox_boundary.py::test_the_sandbox_root_is_read_only_and_the_sized_mounts_are_not",
            "test_security_claims.py::test_sandbox_runs_as_nobody_with_no_network",
            "test_agent_permissions.py::test_anything_not_listed_is_refused_and_recorded",
            "test_agent_permissions.py::test_an_agent_with_no_data_prefix_reaches_no_data",
        ],
    ),
    (
        "3.13.6",
        "Deny network communications by default, allow by exception",
        PARTIAL,
        (
            "For the kernel's own calls: air-gap mode is on unless it is turned off, "
            "and the kernel's calls then go to loopback only. Sandboxed code has no "
            "network interface at all"
        ),
        (
            "Deny-by-default at the system's boundaries: firewall rules of the host "
            "and the network. Air-gap mode can be turned off"
        ),
        "AIR_GAP.md, SANDBOX.md",
        [
            "test_air_gap.py::test_the_default_is_on_and_a_remote_endpoint_is_refused",
            "test_air_gap.py::test_loopback_urls_are_allowed",
            "test_security_claims.py::test_sandbox_runs_as_nobody_with_no_network",
        ],
    ),
    (
        "3.13.8",
        "Implement cryptographic mechanisms to prevent unauthorized disclosure of CUI during transmission",
        PARTIAL,
        (
            "With the console on, what a browser is shown (the audit log, the posture "
            "report, the people and the settings) crosses the network only in TLS "
            "1.3 with an AES-GCM suite, to a client with a certificate the kernel "
            "trusts (a test login excepted, next column). The console's own link to the kernel is a Unix socket on the "
            "machine"
        ),
        (
            "Not in a validated module as shipped (3.13.11). The kernel's calls to "
            "an inference engine on loopback are plain HTTP, and an audit export is "
            "plain syslog to a loopback target. A remote operator reaches a "
            "loopback console through a tunnel the organization provides. Other "
            "transmissions of the host and the network are the organization's. While a signed test login is on with a loopback bind, the handshake may finish with no client certificate, and a test session's cookie is bound to no certificate: a bearer value for any connection that presents none. Posture's `console_test_login` fails meanwhile (3.5.2)"
        ),
        "CONSOLE_PROCESS.md, FIPS.md, AIR_GAP.md",
        [
            "test_console_tls.py::test_a_tls_13_handshake_with_a_client_certificate_succeeds",
            "test_console_tls.py::test_a_tls_12_client_is_refused_and_no_request_is_counted",
            "test_console_unit.py::test_only_tls_13_with_an_aes_gcm_suite_passes_the_check_after_a_handshake",
            "test_console_unit.py::test_the_openssl_configuration_names_tls_13_and_the_two_aes_gcm_suites_only",
            "test_console_api.py::test_the_console_socket_is_0660_in_its_group_in_a_0710_directory",
        ],
    ),
    (
        "3.13.9",
        "Terminate network connections at the end of a session or after inactivity",
        PARTIAL,
        (
            "With the console on, a connection to it is closed by the console at its "
            "next reply once it is a minute old and at 90 seconds at most. A "
            "connection that sends no byte in 5 seconds, one that has not finished "
            "its handshake in 10 and a request that has not arrived in 10 are "
            "closed, a request that takes over 30 seconds is answered 408, and a "
            "session ends at its idle and absolute limits (3.1.11). The console "
            "ends itself after 600 seconds with no session and no connection"
        ),
        (
            "The connections of a browser to the console only. Connections of the "
            "host and the network, and the TCP connection of an SSH tunnel in front "
            "of the console, are the organization's. The limits are fixed in the "
            "console and the idle and absolute limits of sessions are signed "
            "settings the organization chooses"
        ),
        "CONSOLE_PROCESS.md, CONSOLE_API.md",
        [
            "test_console_web.py::test_idle_limits_count_only_user_actions_and_a_connection_is_closed_after_a_minute",
            "test_console_web.py::test_a_connection_that_never_finishes_its_handshake_is_closed",
            "test_console_web.py::test_a_request_that_stalls_is_answered_408_and_the_console_goes_on",
            "test_console_unit.py::test_a_connection_is_old_after_a_minute",
            "test_console_process.py::test_the_console_exits_when_nothing_has_used_it_for_the_idle_time",
        ],
    ),
    (
        "3.13.10",
        "Establish and manage cryptographic keys",
        PARTIAL,
        (
            "The master key is created once, owner-only, and reached through a key "
            "provider: a file, or sealed to a TPM 2.0 chip; the `passphrase` provider "
            "starts on a keystore instead, its key-encryption key derived from an "
            "operator passphrase with PBKDF2. Migration, a recovery "
            "bundle and restore are commands, each recorded. On one master key the audit "
            "and state keys are derived separately with HKDF; a keystore derives "
            "nothing. No provider creates a key beside stored records, "
            "and the `tpm2` provider makes none beside a keyed audit log. A new "
            "`tpm2` store starts on a keystore, a `tpm2` "
            "store on one sealed master key can move to one, and a `file` "
            "store to the `passphrase` provider's: records, state and audit keys of "
            "their own, wrapped with AES-256 Key Wrap under a key-encryption key the "
            "TPM seals or the passphrase gives, recorded in the audit log and "
            "compared with it at each start. `keys rotate` gives records, agent "
            "state or the audit log a new key and keeps the old one to read or "
            "check what it wrote, and "
            "`keys rewrite` and `state rewrite` re-encrypt what older keys wrote. A key nothing needs "
            "can be retired, and then destroyed, each refused while a stored "
            "record opens only under it. `keys rotate --kek` replaces the "
            "key-encryption key, writing a recovery bundle of the new one first. "
            "A running kernel rotates the records, state and audit keys itself "
            "at a set age (90 days by default), only with a recovery bundle on "
            "record, and moves old records to the new key. For the console, "
            "`keygen` makes an EC P-384 server key owned by the console's user, "
            "mode 0600, and never replaces one that exists; the console serves "
            "only the certificate the signed settings name by SHA-256 and refuses a "
            "key others can read; a CA is trusted only when the signed settings name "
            "its SHA-256, and a CRL is imported only when a trusted CA signed it, "
            "and each CRL must be fresh for a session to open"
        ),
        (
            "The key-encryption key is rotated only by a command, and a store "
            "without a keystore has one key that is never rotated. A destroyed key remains in "
            "earlier copies of the keystore. The `file` provider has no keystore, and a "
            "`tpm2` store on one sealed master key has one only after a command. "
            "A new store has no recovery bundle until an operator exports one. "
            "The default provider keeps the key in a plaintext file. Custody of "
            "recovery bundles. The console's server key is a file of the console's "
            "user, not sealed, rotated or backed up by the kernel, and the "
            "certificate is renewed by hand. CRLs reach the kernel by hand, from "
            "media, and a CA's CRL is the organization's to obtain"
        ),
        "KEY_PROVIDERS.md, CONSOLE_PROCESS.md, CONSOLE_TRUST.md",
        [
            "test_keys.py::test_a_provider_with_no_key_cannot_start_a_store_that_holds_data",
            "test_keys_cli.py::test_v010_data_decrypts_under_tpm2_after_migration",
            "test_audit_keyed.py::test_the_audit_key_is_hkdf_of_the_master_key",
            "test_known_limitations.py::test_there_is_one_key_and_no_rotation",
            "test_keystore_migrate.py::test_a_sealed_master_key_becomes_a_keystore_and_no_stored_file_is_rewritten",
            "test_keystore_migrate.py::test_a_keystore_the_log_did_not_record_stops_the_start",
            "test_keystore_rotate.py::test_new_records_go_under_the_new_key_and_old_ones_still_open",
            "test_keystore_retire.py::test_a_key_that_records_still_need_is_not_retired",
            "test_keystore_kek.py::test_every_key_is_wrapped_under_a_new_kek_and_none_of_them_changes",
            "test_key_rotation_auto.py::test_at_the_age_each_key_gets_a_successor_and_the_kernel_goes_on_with_it",
            "test_key_rotation_auto.py::test_a_process_that_dies_anywhere_in_a_rotation_leaves_a_store_that_starts",
            "test_passphrase_provider.py::test_the_first_start_makes_a_keystore_and_a_salt_and_no_key_is_on_disk",
            "test_passphrase_provider.py::test_the_migration_is_recorded_under_the_key_the_store_had",
            "test_tpm_first_start.py::test_a_new_store_starts_on_a_keystore_under_a_sealed_key_encryption_key",
            "test_tpm_first_start.py::test_a_first_start_cut_short_is_finished_with_the_keys_it_made",
            "test_tpm_first_start.py::test_a_store_that_holds_what_a_key_made_and_has_no_key_is_refused",
            "test_tpm_first_start.py::test_enrolling_pinning_and_sponsoring_before_the_first_start_leaves_a_new_store",
            "test_tpm_first_start.py::test_another_stores_first_keystore_is_not_put_over_a_store_with_records",
            "test_tpm_first_start.py::test_a_first_start_needs_nobody_and_writes_no_recovery_bundle",
            "test_console_unit.py::test_keygen_makes_a_private_p384_key_and_a_self_signed_certificate_for_loopback",
            "test_console_unit.py::test_keygen_never_replaces_a_key",
            "test_console_process.py::test_a_server_certificate_the_settings_do_not_name_is_refused",
            "test_console_process.py::test_a_server_key_others_can_read_or_that_is_missing_is_refused",
            "test_console_trust.py::test_a_ca_that_is_staged_but_not_named_by_the_settings_admits_nothing",
            "test_console_trust.py::test_a_crl_not_signed_by_a_bundle_ca_is_refused",
        ],
    ),
    (
        "3.13.11",
        "Validated cryptography protecting the confidentiality of CUI",
        GAP,
        (
            "Every cryptographic call is listed in `docs/FIPS.md` with its algorithm "
            "and the library or device that provides it, and a test fails when a new "
            "one appears. The algorithms are approved ones except scrypt, used only "
            "to open recovery bundles of format version 1. `NGARI_FIPS=1` refuses "
            "to start unless both cryptographic libraries are FIPS-only, and then "
            "draws keys, IVs, salts and nonces from OpenSSL's generator. With "
            "`NGARI_FIPS=1` the console process starts only when its TLS library is "
            "a system one restricted to a FIPS provider, and the TLS suites it "
            "serves are AES-GCM"
        ),
        (
            "As shipped no call runs inside a validated module: `cryptography` uses "
            "the OpenSSL built into its wheel, and with `NGARI_FIPS=1` the kernel "
            "refuses to start on it. Built from source against the system OpenSSL "
            "every call runs in that system's FIPS provider, as a recorded build and "
            "test run show; a provider with a CMVP certificate is the deployment's. Outside FIPS mode random numbers come from the "
            "operating system"
        ),
        "FIPS.md",
        [
            "test_fips_inventory.py::test_the_document_lists_every_primitive_the_code_uses",
            "test_approved_random.py::test_in_fips_mode_the_master_key_and_every_iv_come_from_openssl",
            "test_approved_random.py::test_a_token_built_here_is_the_librarys_byte_for_byte",
            "test_known_limitations.py::test_scrypt_only_opens_version_1_recovery_bundles",
            "test_fips_mode.py::test_required_and_not_fips_only_nothing_starts",
            "test_console_fips.py::test_handshakes_under_fips_use_approved_suites_with_ec_and_rsa_cards",
            "test_console_process.py::test_fips_mode_without_a_fips_provider_does_not_start",
        ],
    ),
    (
        "3.13.15",
        "Protect the authenticity of communications sessions",
        PARTIAL,
        (
            "With the console on, the TLS 1.3 session is mutual: the browser "
            "presents a certificate the kernel then checks (a test login excepted, "
            "next column), and the console serves "
            "only the certificate whose SHA-256 the signed settings name. The session cookie is "
            "`__Host-` prefixed, `Secure`, `HttpOnly` and `SameSite=Strict`, and is "
            "bound to the SHA-256 of the certificate its connection presented. A "
            "POST needs the session's token, the console's own origin and a JSON "
            "content type, and a request for another host is refused"
        ),
        (
            "The kernel cannot see the TLS handshake. A console process that is "
            "taken over can open a session as any enrolled operator with a console "
            "role whose certificate it holds, and read what that operator's role "
            "reads, until the certificate is revoked or the role removed. On a "
            "loopback bind the settings may name no certificate, and the console "
            "then serves the one it holds. While a signed test login is on with a "
            "loopback bind, the handshake may finish with no client certificate, "
            "and a test session's cookie is bound to no certificate: a bearer "
            "value for any connection that presents none. Posture's "
            "`console_test_login` fails meanwhile (3.5.2). The pages are a placeholder, and the browser, "
            "the card software and the path to the console are outside the kernel. "
            "Other communications sessions of the system are the organization's"
        ),
        "CONSOLE_PROCESS.md, CONSOLE_API.md",
        [
            "test_console_web.py::test_the_session_cookie_is_host_only_secure_http_only_and_strict",
            "test_console_web.py::test_a_cookie_replayed_on_another_certificate_ends_the_session",
            "test_console_web.py::test_a_post_that_fails_a_cross_site_rule_changes_nothing",
            "test_console_web.py::test_a_host_the_console_does_not_serve_is_refused",
            "test_console_process.py::test_the_server_certificate_the_settings_name_is_served",
        ],
    ),
    (
        "3.13.16",
        "Protect the confidentiality of CUI at rest",
        PARTIAL,
        (
            "Records stored through the data plane are encrypted with Fernet "
            "(AES-128-CBC with HMAC-SHA256), or with AES-256-GCM under the "
            "records keys a keystore makes, each record bound to its name. The "
            "agent registry, tasks and messages are encrypted the same two ways "
            "under `NGARI_ENCRYPT_STATE=1`. The key can be sealed to a "
            "TPM, or on a machine without one held in a keystore under a key "
            "derived from an operator passphrase"
        ),
        (
            "Not in a validated module as shipped (3.13.11). A default install "
            "encrypts records and agent state with AES-128. Agent state is plaintext "
            "by default; the digital twin, sync ledger and audit log always. The "
            "default key is a plaintext file, and the passphrase provider cannot "
            "start unattended without a passphrase file kept apart from the data. "
            "Disk encryption of the host"
        ),
        "KEY_PROVIDERS.md, AGENT_STATE.md, KNOWN_LIMITATIONS.md",
        [
            "test_security_claims.py::test_data_at_rest_is_a_fernet_token",
            "test_state_encryption.py::test_with_the_setting_on_nothing_under_agents_is_readable",
            "test_known_limitations.py::test_agent_state_is_plaintext_by_default",
            "test_known_limitations.py::test_the_default_key_is_a_plaintext_file",
        ],
    ),
    (
        "3.14.1",
        "Identify, report and correct system flaws",
        PARTIAL,
        (
            "For the kernel itself: a reporting address and fix times in "
            "`SECURITY.md`, dependency advisories checked in CI, and fixed defects "
            "listed under Security in the changelog"
        ),
        "Patching deployed systems",
        "SECURITY.md, CI.md",
        [
            "test_threat_model_claims.py::test_the_supply_chain_checks_t6_names_run_in_ci"
        ],
    ),
    (
        "3.14.2",
        "Protect against malicious code",
        PARTIAL,
        (
            "Agent code and a model's tool calls are where untrusted code enters; "
            "both pass through the sandbox or the declared-tools check"
        ),
        "Malicious code protection on the host",
        "SANDBOX.md, AGENT_RUNTIME.md",
        [
            "test_sandbox_boundary.py::test_the_restricted_profile_applies_by_default",
            "test_schema_check.py::test_undeclared_tools_count_toward_the_stop",
        ],
    ),
    (
        "3.14.6",
        "Monitor communications traffic for attacks",
        PARTIAL,
        (
            "The compliance report gives each interface's byte counters measured from "
            "`/proc/net/dev` since start, so traffic on an air-gapped node shows"
        ),
        "It measures and does not detect attacks. Network monitoring",
        "AIR_GAP.md",
        ["test_security_claims.py::test_air_gap_is_measured_from_proc_net_dev"],
    ),
    (
        "3.14.7",
        "Identify unauthorized use of the system",
        PARTIAL,
        (
            "Any named operator can suspend an agent at once with their card. "
            "Refused operator checks, refused sponsorships and commands attempted "
            "without the needed role are recorded with the reason, and audit "
            "verification shows a log that was edited. A task that passes a limit "
            "its agent's sponsor signed, or the default where the manifest gives "
            "none (steps, tool calls, tokens or seconds), or that repeats a call "
            "with no new result, makes no progress or fails calls in a row, is "
            "held by the runaway guard: the kernel writes `runaway_tripped`, "
            "pauses the agent, and lifts the pause only on an operator's card, "
            "which is recorded and which `agents resume` and `release` read the "
            "tries of first (3.1.8): resuming needs the sponsor role when roles are "
            "set, and ending the task any named operator. `posture` fails while a "
            "trip is open. `agents trips` lists the open trips and every task held "
            "with no trip, and exits 1 while one is open; `agents end-held` ends "
            "such a task on an operator's card. A model request by a suspended or "
            "paused agent, or in a task whose delegator is stopped, is recorded "
            "as `agent_denied` with its reason, so a stopped agent's attempted "
            "use stands in the log (3.1.1, 3.3.1)"
        ),
        (
            "Reviewing the log. Intrusion detection on the host. The guard binds "
            "the kernel's tool loop inside a task and not an agent that calls an "
            "engine itself, nor the application's own tools; a limit measures spend "
            "and not whether the use was authorized"
        ),
        "AUDIT_LOG.md, PIV_CAC.md, RUNAWAY.md",
        [
            "test_operator_auth.py::test_the_gate_stops_a_wrong_pin_and_audits_the_failure",
            "test_agent_manifests.py::test_a_wrong_pin_is_refused_and_recorded",
            "test_operator_roles.py::test_an_operator_without_the_role_is_refused_and_recorded",
            "test_agent_permissions.py::test_anything_not_listed_is_refused_and_recorded",
            "test_agent_suspension.py::test_the_kernel_refuses_a_suspended_agent_from_its_next_call",
            "test_runaway_scheduler.py::test_a_task_is_held_at_task_steps_and_not_failed",
            "test_runaway_release.py::test_a_trip_of_an_agents_task_pauses_it_file_first_then_one_entry",
            "test_runaway_release.py::test_a_sponsor_resumes_a_ceiling_trip_once_with_a_raised_ceiling",
            "test_runaway_release.py::test_posture_fails_while_a_trip_is_open_or_its_record_is_gone_unreleased",
            "test_runaway_release.py::test_a_release_on_a_card_at_its_final_try_is_refused_before_the_pin",
            "test_held_task_end.py::test_agents_trips_lists_the_hold_until_its_end_is_filed_and_then_until_it_ends",
            "test_agent_suspension.py::test_a_request_is_refused_when_an_agent_that_delegated_the_task_is_stopped",
        ],
    ),
]

# Requirements the kernel does not address, with why. Every requirement not
# in ROWS must be named here.
ORGANIZATION = [
    (
        "3.1.6",
        (
            "Accounts of the host. The kernel makes no account: operators are "
            "cards pinned to user ids, and the console process runs as a user of "
            "its own (3.1.5)"
        ),
    ),
    (
        "3.1.14",
        (
            "Routing remote access through managed access control points. The "
            "kernel's process listens on no TCP or UDP port, and the console, "
            "when enabled, is the one way a browser reaches it; as shipped it "
            "listens on loopback only, so the tunnel or boundary device that "
            "carries a remote operator to it is the organization's"
        ),
    ),
    ("3.1.16, 3.1.17, 3.1.18", "Wireless access and mobile devices"),
    ("3.1.21, 3.1.22", "Portable storage on external systems; public systems"),
    ("3.2.1, 3.2.2, 3.2.3", "Awareness and training"),
    (
        "3.3.3, 3.3.5",
        (
            "Reviewing which events are logged and correlating audit records. The "
            "kernel's audit actions are a fixed, documented set"
        ),
    ),
    (
        "3.3.7",
        (
            "An authoritative time source. The kernel records the host clock in UTC "
            "and does not check it"
        ),
    ),
    ("3.4.4, 3.4.9", "Security impact analysis; software users install"),
    (
        "3.5.8, 3.5.9",
        (
            "Reuse of passwords and temporary passwords. Operators use cards, and "
            "a card's PIN policy is its issuer's; the kernel hands a card PIN to "
            "the card and keeps none. It keeps no history of passphrases and has "
            "no password that is changed at first use. The console's test-login "
            "PIN, which the kernel makes, lasts at most 24 hours and locks after "
            "3 wrong tries in 15 minutes (3.1.8)"
        ),
    ),
    (
        "3.6.1, 3.6.2, 3.6.3",
        (
            "Incident response. The audit log is evidence for it, as are the "
            "entries of the stop and release commands (`agents suspend`, the "
            "runaway pause, `agents release` and `agents end-held`). The kernel "
            "has no incident-handling process, reporting or exercise: those are "
            "the organization's"
        ),
    ),
    ("3.7.1, 3.7.2, 3.7.3, 3.7.4, 3.7.5, 3.7.6", "Maintenance"),
    (
        "3.8.1, 3.8.2, 3.8.3, 3.8.4, 3.8.5, 3.8.6, 3.8.7, 3.8.8",
        (
            "Handling, marking, transport and sanitization of media. The kernel's "
            "`delete()` is a best-effort overwrite, not sanitization"
        ),
    ),
    ("3.9.1, 3.9.2", "Personnel security"),
    ("3.10.1, 3.10.2, 3.10.3, 3.10.4, 3.10.5, 3.10.6", "Physical protection"),
    ("3.11.1, 3.11.3", "Risk assessment and remediation across the organization"),
    (
        "3.12.1, 3.12.2, 3.12.3, 3.12.4",
        (
            "Security assessment, plans of action and the system security plan. This "
            "map and `KNOWN_LIMITATIONS.md` are input to them"
        ),
    ),
    (
        "3.13.2",
        (
            "Security engineering principles across the organization's systems. The "
            "kernel's own are in `THREAT_MODEL.md`"
        ),
    ),
    (
        "3.13.5, 3.13.7, 3.13.12, 3.13.14",
        "Network segments, split tunneling, collaborative devices and voice",
    ),
    (
        "3.13.13",
        (
            "Mobile code: code obtained from remote systems and run without explicit "
            "installation. The kernel runs agent code only in its sandbox "
            "(`SANDBOX.md`)"
        ),
    ),
    (
        "3.14.3, 3.14.4, 3.14.5",
        (
            "Security alerts, updates to malicious code protection and scanning of "
            "the host"
        ),
    ),
]


def all_requirements() -> list[str]:
    return [
        f"{fam}.{n}"
        for fam, (_, count) in FAMILIES.items()
        for n in range(1, count + 1)
    ]


def _key(requirement: str) -> tuple[int, ...]:
    return tuple(int(part) for part in requirement.split("."))


def test_names(tests: Path = TESTS) -> set[str]:
    """Every `file::function` test id under tests/, read from the source."""
    found = set()
    for path in sorted(tests.glob("test_*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                node.name.startswith("test_")
            ):
                found.add(f"{path.name}::{node.name}")
    return found


def problems(rows=ROWS, organization=ORGANIZATION, known_tests=None) -> list[str]:
    """What is wrong with the map's data: an empty list when it is sound."""
    known_tests = test_names() if known_tests is None else known_tests
    errors = []
    mapped = [row[0] for row in rows]
    left = [r.strip() for ids, _ in organization for r in ids.split(",")]
    for requirement in sorted(set(mapped + left), key=_key):
        if (mapped + left).count(requirement) > 1:
            errors.append(f"{requirement}: named more than once")
    every = set(all_requirements())
    errors += [
        f"{r}: not a requirement" for r in sorted(set(mapped + left) - every, key=_key)
    ]
    errors += [
        f"{r}: not accounted for" for r in sorted(every - set(mapped + left), key=_key)
    ]
    if mapped != sorted(mapped, key=_key):
        errors.append("rows are out of order")
    for requirement, _title, status, does, remaining, pages, tests in rows:
        if status not in STATUSES:
            errors.append(f"{requirement}: unknown status {status!r}")
        if not does or not remaining:
            errors.append(f"{requirement}: both statements are needed")
        if status != GAP and not tests:
            errors.append(f"{requirement}: no test shows it")
        errors += [
            f"{requirement}: no such test {t}" for t in tests if t not in known_tests
        ]
        for page in pages.split(", "):
            if not (DOCS / page).is_file() and not (REPO_ROOT / page).is_file():
                errors.append(f"{requirement}: no such page {page}")
    return errors


def render(rows=ROWS, organization=ORGANIZATION) -> str:
    counts = {s: sum(1 for row in rows if row[2] == s) for s in STATUSES}
    left = sum(len(ids.split(",")) for ids, _ in organization)
    cited = len({t for row in rows for t in row[6]})
    lines = [
        "# NIST SP 800-171 control map",
        "",
        "Generated by `python scripts/controls.py`; do not edit it by hand. A test",
        "fails when it is out of date or cites a test or a page that does not exist.",
        "",
        "The 110 security requirements of NIST SP 800-171 Revision 2, the revision",
        "32 CFR 170.14 names for CMMC Level 2, and where the kernel stands on each.",
        "NIST withdrew Revision 2 in May 2024 in favor of Revision 3; this map",
        "follows the revision the CMMC rule cites.",
        "",
        "This is input to an organization's system security plan, not an assessment.",
        "No requirement is met by software alone: an organization is assessed, and",
        "the kernel is one component of its system. No certification is claimed.",
        "",
        'A row that reads "With the console on" describes the console process in',
        "`core/console`, which `CONSOLE_API.md` does not count as part of the kernel,",
        "and the kernel's side of its socket.",
        "",
        "| Status | Requirements | Meaning |",
        "|--------|--------------|---------|",
        (
            f"| {IMPLEMENTED} | {counts[IMPLEMENTED]} | The kernel's part is built and "
            "tested; the organization's part is in the last column |"
        ),
        (
            f"| {PARTIAL} | {counts[PARTIAL]} | Part of the kernel's part is built; what "
            "is missing is stated |"
        ),
        (
            f"| {GAP} | {counts[GAP]} | The kernel bears on the requirement and does not "
            "meet its part |"
        ),
        f"| Organization | {left} | The kernel does not address it |",
        "",
        f"{cited} tests are cited. `KNOWN_LIMITATIONS.md` lists the same gaps by",
        "feature.",
    ]
    for family, (name, _) in FAMILIES.items():
        mine = [row for row in rows if row[0].rsplit(".", 1)[0] == family]
        if not mine:
            continue
        lines += [
            "",
            f"## {family} {name}",
            "",
            "| Requirement | Status | The kernel | Not built, or the organization's | Docs |",
            "|-------------|--------|------------|----------------------------------|------|",
        ]
        for requirement, title, status, does, remaining, pages, _ in mine:
            lines.append(
                f"| {requirement} {title} | {status} | {does} | {remaining} | {pages} |"
            )
    lines += [
        "",
        "## Not addressed by the kernel",
        "",
        "| Requirements | Why |",
        "|--------------|-----|",
    ]
    lines += [f"| {ids} | {why} |" for ids, why in organization]
    lines += ["", "## Tests", ""]
    for requirement, title, _status, _does, _remaining, _pages, tests in rows:
        if not tests:
            continue
        lines += [f"### {requirement}", "", title + ".", ""]
        lines += [f"- `tests/{test}`" for test in tests]
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="fail if out of date")
    args = ap.parse_args(argv)
    errors = problems()
    for error in errors:
        print(f"controls: {error}", file=sys.stderr)
    text = render()
    if args.check:
        current = MAP.read_text(encoding="utf-8") if MAP.exists() else ""
        if current != text:
            print(f"controls: docs/{MAP.name} is out of date; run "
                  "python scripts/controls.py", file=sys.stderr)  # fmt: skip
            return 1
        return 1 if errors else 0
    if errors:
        return 1
    MAP.write_text(text, encoding="utf-8")
    print(f"wrote docs/{MAP.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
