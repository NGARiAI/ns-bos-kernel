# Console tests

What the console's tests show, claim by claim, and how to run them. The
console is described in `docs/CONSOLE_PROCESS.md`; the browser tests are the
`tests/test_console_browser.py` file and run in CI as `make browser`
(`CI.md`, Browser tests).

## What is not shown

Automated accessibility checks find a subset of the failures a person
meets. axe-core, at the WCAG 2.2 A and AA tags, reports the rules it can
decide from the page; it cannot judge whether alternative text is accurate,
whether the reading order makes sense, whether a label means what the
control does, or how a page sounds in a screen reader. These are not done:

- A manual pass with a screen reader, in any browser.
- A full accessibility audit by a person, and a report of the console
  against any accessibility standard.

Nothing here states that the console meets WCAG, Section 508 or any other
accessibility standard. The tests show the checks listed below pass on the
pages and states they name, in one browser engine (headless Chromium).
`KNOWN_LIMITATIONS.md` lists the same limit and a test pins it.

axe also reports checks it cannot decide and marks them for a person to
review. At the pages as drawn at 1280 by 720 these are the contrast of
numbers in the tables and meters of the agent's page, which axe cannot
decide because it finds their background partly obscured. One test measures
each element axe leaves undecided against the colours behind it and requires
the ratio the rule asks for, and requires that no other rule is left
undecided. That measures the text it is shown; it is not a review of every
state of every page.

## Running them

The browser tests need Playwright and its Chromium headless shell, Node
packages for axe-core, and the console's own virtual environment:

    make console-venv
    make browser

`make browser` installs the browser build the locked Playwright pins,
verifies it, builds the UI packages from their lock and runs the file with
`NGARI_REQUIRE_BROWSER=1` and `NGARI_REQUIRE_NODE=1`, so a missing browser
or axe-core is a failure and not a skip. By hand, set those two variables,
`NGARI_CONSOLE_PYTHON` to the console venv's interpreter and
`PLAYWRIGHT_BROWSERS_PATH` to the browser directory, and run
`python -m pytest tests/test_console_browser.py -q`. The FIPS file runs
through `make test-console-fips`.

Each browser test starts the real console process on a listener it is
handed, against a kernel console service in the test process that holds the
data the test wrote, and drives Chromium with a client certificate. A few
tests rewrite a reply of the console to show how a page draws a refusal or an
odd value, and say so. A test that needs a clock moves the kernel service's
clock or Playwright's page clock. The tests added for these claims wait on an
element, a response or the count of the page's outstanding fetches, and not on
a fixed time; some older tests in the file still use short fixed waits.

## Claims and the tests that show them

Tests are in `tests/test_console_browser.py` unless a file is named.

| Claim | Tests |
|---|---|
| Each of the nine pages loads from the real console with the kernel's data | `test_the_page_list_names_all_nine_pages_and_each_one_loads`, `test_every_page_loads_from_the_console_with_the_kernels_data_and_no_policy_violation` |
| No Content Security Policy or Trusted Types violation on any page | `test_every_page_loads_from_the_console_with_the_kernels_data_and_no_policy_violation`, `test_the_page_loads_and_runs_with_no_policy_violation`, and the `no_violations` check at the end of each page test |
| The policy is enforced by the browser | `test_the_browser_blocks_inline_script_eval_wasm_and_a_remote_module_in_the_console_page`, `test_the_browser_blocks_a_remote_fetch_image_frame_and_stylesheet`, `test_every_kind_of_reply_carries_the_security_headers_in_the_browser` |
| axe-core at the WCAG 2.2 A and AA tags finds nothing on any page, in the light and the dark scheme | the consent screen: `test_the_consent_screen_has_no_accessibility_violation`; Overview, Audit log, Posture: `test_overview_has_no_accessibility_violation_in_either_colour_scheme`, `test_audit_log_shows_entries_newest_first_and_verifies_from_the_page`, `test_posture_lists_each_check_with_its_status_and_has_no_violation`; Agents, one agent, Approvals, People and keys: `test_the_new_pages_have_no_accessibility_violation_in_either_colour_scheme`; Models and budgets, AI-BOM and exports, Settings: `test_the_last_three_pages_have_no_accessibility_violation_in_either_scheme`; the signed-out page, in both schemes: `test_the_consent_screen_and_the_sign_in_again_button_work_from_the_keyboard_alone`; the test-login band: `test_a_test_login_shows_the_band_between_the_marking_and_the_header` |
| No page scrolls sideways at 320 px, the consent screen included | `test_no_page_scrolls_sideways_at_320_px`, `test_the_new_pages_do_not_scroll_sideways_at_320_px`, `test_the_last_three_pages_do_not_scroll_sideways_at_320_px`, `test_the_page_list_folds_into_a_pages_button_at_320_px_and_identifiers_stay_whole` |
| At 200 percent zoom (a 640 px viewport at device scale 2, the size of a 1280 px window at 200 percent) every page keeps the words of its main region, its headings and its named controls, the words and links of the header, footer and page list, shows no text cut at its box that was whole at 1280 px, has no sideways scroll outside a table's own scroll region, and axe finds nothing at the WCAG 2.2 tags (light scheme) | `test_every_page_holds_its_content_at_200_percent_zoom` |
| With reduced motion and forced colours on, every page keeps the words, headings and named controls of its main region, no element has a transition or animation, a status keeps its border, and axe finds nothing (its contrast rule is skipped in forced colours, because the browser replaces the colours the page asks for) | `test_every_page_stays_usable_and_clean_with_reduced_motion_and_forced_colours` |
| Every interactive table, disclosure, drawer, menu and combobox works from the keyboard | Audit log rows and drawer: `test_audit_log_row_opens_its_entry_by_keyboard_and_escape_returns_to_the_row`, `test_arrow_keys_move_down_the_audit_rows_without_opening_an_entry_until_enter`; Agents: `test_a_row_of_the_agents_table_opens_its_agent_from_the_keyboard`; People: `test_the_people_table_is_reached_and_read_by_keyboard`; the last three pages' tables and command blocks: `test_the_tables_and_command_blocks_of_the_last_pages_are_reached_by_keyboard`; the posture filter and notes: `test_posture_status_filter_works_from_the_keyboard_and_a_check_note_opens`; the JSON disclosure: `test_aibom_says_which_source_was_not_read_and_shows_the_json_by_keyboard`; the export: `test_the_export_is_started_from_the_keyboard_by_an_operator`; the operator menu and the action combobox: `test_the_operator_menu_and_the_action_list_work_from_the_keyboard_alone`; the page list: `test_the_page_list_folds_into_a_pages_button_at_320_px_and_identifiers_stay_whole`; the consent screen and signing in again: `test_the_consent_screen_and_the_sign_in_again_button_work_from_the_keyboard_alone`; the idle warning: `test_the_idle_warning_takes_focus_and_one_action_keeps_the_session_until_the_idle_end` |
| Every control of each page, as first drawn at 1280 by 720, of the audit page with an entry open, and of one agent's page, is reached by Tab or, in the first ten rows of a grid and in a group of toggles, by the arrow keys from the row or toggle that is a stop. Each stop shows a ring of at least 2 px, in a colour that is not clear and not the colour behind it, that its element does not show when focus is away, and is not under another element at the centre of the control | `test_every_control_of_every_page_is_reached_by_tab_or_arrows_with_a_ring_at_its_centre` |
| Focus order runs from the skip link through the header and the page list to the page, and the skip link moves focus to the main region | `test_focus_order_runs_from_the_skip_link_through_the_header_and_page_list_to_the_page` |
| Copy buttons and other icon buttons in table cells are at least 24 by 24 px at 1280 and 320 px | `test_the_copy_buttons_in_the_audit_rows_are_24_by_24_px` |
| axe's undecided results are the contrast of some text, and that text measures as passing | `test_what_axe_leaves_undecided_is_the_contrast_of_some_text_and_measures_as_passing` |
| A viewer is offered no operator control on any page and the server refuses each one | `test_a_viewer_is_offered_no_operator_control_on_any_page_and_the_server_refuses_each`, `test_a_viewer_is_offered_no_confirm_code_and_the_server_refuses_the_route`, `test_the_export_is_not_offered_to_a_viewer_and_the_route_refuses_it`; at the HTTP level `test_an_operator_with_no_console_role_and_a_viewer_get_their_reasons` in `tests/test_console_web.py` |
| A browser with no client certificate, a revoked one, an expired one or one from another authority gets no page and the console counts no request | `test_a_browser_with_no_certificate_gets_no_page_and_no_request_is_counted`, `test_a_browser_with_a_revoked_certificate_gets_no_page_and_no_request_is_counted`, `test_a_browser_with_an_expired_certificate_gets_no_page_and_no_request_is_counted`, `test_a_browser_with_a_certificate_from_another_authority_gets_no_page`; the same cases in `tests/test_console_tls.py` |
| A TLS 1.2 client and a ChaCha20-only client reach no route | `test_a_tls_12_client_is_refused_and_no_request_is_counted`, `test_a_client_offering_only_chacha20_gets_no_answer` in `tests/test_console_tls.py` |
| The kernel's process holds no TCP or UDP socket while the console serves and a browser is logged in | `test_the_kernel_process_opens_no_internet_socket_while_a_browser_is_connected`; `test_the_kernel_process_holds_no_tcp_or_udp_socket_while_the_console_listens` in `tests/test_console_process.py` |
| The console under the FIPS provider starts, completes handshakes with the approved suites, refuses TLS 1.2 and ChaCha20, and serves its pages, files and API | `tests/test_console_fips.py` (every test in the file; they skip outside the FIPS test environment, and `make test-console-fips FIPS_ENV=file` makes a skip a failure) |
| A test login shows its band and opens a read-only session: no operator control in the page, and the server refuses each operator route | `test_a_test_login_shows_the_band_between_the_marking_and_the_header`, `test_a_test_login_session_is_read_only_in_the_page_and_at_the_server` (all nine pages), `test_a_session_on_a_test_pin_is_offered_no_confirm_code_and_the_server_refuses_it` |
| The idle limit in a browser: a warning that takes focus, one action that extends the session past its first end, and the end after the extended time | `test_the_idle_warning_takes_focus_and_one_action_keeps_the_session_until_the_idle_end` (page clock). The console's own idle end, in real time, is `test_idle_limits_count_only_user_actions_and_a_connection_is_closed_after_a_minute` in `tests/test_console_web.py` |
| The absolute limit ends a session at its next call | `test_a_session_at_the_end_of_its_lifetime_is_ended_at_the_next_call_in_the_browser` (the kernel's clock moved); the page's lifetime line is read in `test_overview_shows_a_paused_agent_in_red_with_the_command_that_releases_it`; the console process's own lifetime drop is `test_a_session_ends_at_its_lifetime_exactly` in `tests/test_console_sessions.py` and the unit test of `Session.expired` in `tests/test_console_unit.py` |
| Sign-out ends the session and removes the cookie | `test_the_operator_menu_sets_the_theme_and_signs_out`, `test_logout_removes_the_cookie_from_the_browser`, `test_a_sign_out_that_does_not_reach_the_console_says_the_session_may_be_open` |
| Each copy button on the nine pages, on the audit drawer and on the pages of two agents (one paused, with its commands) copies what its neighbour shows (a command as drawn or up to the first word the person replaces, a full digest, a hash's first and last digits). The confirm code and the newest export's digest are not in this sweep | `test_each_copy_button_copies_what_its_neighbour_shows`, `test_the_entry_drawer_has_copy_buttons_for_the_hashes_and_the_entry`, `test_the_copied_suspend_command_ends_at_the_reason_flag` |
| The browser keeps nothing beyond the theme and the session cookie: no `sessionStorage`, IndexedDB, CacheStorage entry or service worker, one `localStorage` key. The pages and API are sent `no-store`, and the sources use none of those APIs | `test_the_browser_keeps_nothing_beyond_the_theme_and_the_session_cookie`; `test_every_kind_of_reply_carries_the_security_headers_in_the_browser`; the source scan in `tests/test_console_ui_build.py` |
| The built UI is what its sources build, and the console serves only the files its manifest names | `test_building_the_sources_again_gives_the_committed_files_byte_for_byte` and `test_the_manifest_names_every_file_and_the_console_accepts_it` in `tests/test_console_ui_build.py`; `test_files_that_differ_from_the_asset_manifest_are_refused` in `tests/test_console_process.py`; `make ui-check` |

## Limits of these tests

- One browser engine, headless Chromium. Playwright presents a client
  certificate through its own TLS proxy, so the handshake the console sees is
  the driver's; the page, cookie and policy behaviour are Chromium's. No card,
  PIN prompt or card reader is used.
- The focus checks read the page's computed styles and the element at the
  centre of a focused control, so a control covered only at a corner is not
  found. They require a ring that is drawn, 2 px wide and not clear, not the
  ratio of its colour to the page. They do not walk menus, dialogs, the consent
  screen or the signed-out screen with Tab, and the arrow walk covers the
  first ten rows of each grid.
- The 200 percent check is a viewport of 640 px at device scale 2, the size of
  a 1280 px window at 200 percent zoom; it is not the browser's own zoom
  control. Its content check compares the words of each page, with each digit
  read as 0 because clocks and ages move, and a plural of "session" as the
  singular.
- Forced colours is Chromium's emulation of the media feature, not Windows
  High Contrast.
- The idle test moves the page's clock. The absolute limit is tested by
  moving the kernel service's clock, since the shortest lifetime the settings
  accept is 300 s.
