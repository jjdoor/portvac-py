import pytest

from portvac.core import (
    normalize_port, parse_signal,
    parse_lsof, parse_ss, parse_netstat_linux, parse_netstat_windows, parse_listeners,
    dedup_listeners, select_by_port, unique_pids, format_table,
)

# ----- normalize_port -------------------------------------------------------

def test_normalize_port_accepts_ints_and_numeric_strings():
    assert normalize_port(3000) == 3000
    assert normalize_port("8080") == 8080
    assert normalize_port("0") == 0
    assert normalize_port("65535") == 65535


def test_normalize_port_rejects_garbage_and_out_of_range():
    with pytest.raises(ValueError):
        normalize_port("abc")
    with pytest.raises(ValueError):
        normalize_port("-1")
    with pytest.raises(ValueError):
        normalize_port("65536")
    with pytest.raises(ValueError):
        normalize_port("3000a")


# ----- parse_signal ---------------------------------------------------------

def test_parse_signal_defaults_to_term_and_strips_sig_prefix():
    assert parse_signal(None) == "TERM"
    assert parse_signal("") == "TERM"
    assert parse_signal("TERM") == "TERM"
    assert parse_signal("sigkill") == "KILL"
    assert parse_signal("KILL") == "KILL"
    assert parse_signal("15") == "TERM"   # numeric -> canonical name
    assert parse_signal("9") == "KILL"


def test_parse_signal_rejects_unknown_signals():
    with pytest.raises(ValueError):
        parse_signal("SIGSEGV")
    with pytest.raises(ValueError):
        parse_signal("99")


# ----- parse_lsof (real macOS output) ---------------------------------------

LSOF_SAMPLE = """COMMAND     PID     USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
rapportd    618 benjamin   11u  IPv4 0x10415ffa2a699725      0t0  TCP *:59505 (LISTEN)
rapportd    618 benjamin   13u  IPv6  0xfd59be99dbab164      0t0  TCP *:59505 (LISTEN)
OrbStack   2529 benjamin   82u  IPv4 0xbf8bb265f3586c58      0t0  TCP 127.0.0.1:32222 (LISTEN)
OrbStack   2529 benjamin   83u  IPv6 0x34f6f7a71ad73a59      0t0  TCP [::1]:32222 (LISTEN)
OrbStack   2529 benjamin  115u  IPv4 0x36e1f1db735e05      0t0  TCP *:5432 (LISTEN)
"""


def test_parse_lsof_parses_real_macos_output_all_address_shapes():
    ls = parse_lsof(LSOF_SAMPLE)
    assert len(ls) == 5
    assert ls[0] == {"port": 59505, "pid": 618, "name": "rapportd", "address": "0.0.0.0", "protocol": "tcp", "family": "ipv4"}
    assert ls[1] == {"port": 59505, "pid": 618, "name": "rapportd", "address": "[::]", "protocol": "tcp", "family": "ipv6"}
    assert ls[2] == {"port": 32222, "pid": 2529, "name": "OrbStack", "address": "127.0.0.1", "protocol": "tcp", "family": "ipv4"}
    assert ls[3] == {"port": 32222, "pid": 2529, "name": "OrbStack", "address": "[::1]", "protocol": "tcp", "family": "ipv6"}
    assert ls[4] == {"port": 5432, "pid": 2529, "name": "OrbStack", "address": "0.0.0.0", "protocol": "tcp", "family": "ipv4"}


def test_parse_lsof_skips_header_and_blank_lines():
    assert parse_lsof("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n") == []
    assert parse_lsof("") == []


# ----- parse_ss (Linux) -----------------------------------------------------

SS_SAMPLE = """State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port  Process
LISTEN  0       128      0.0.0.0:3000          0.0.0.0:*          users:(("node",pid=12345,fd=23))
LISTEN  0       128      127.0.0.1:5432        0.0.0.0:*          users:(("python",pid=12346,fd=4))
LISTEN  0       128      [::]:8080             [::]:*             users:(("nginx",pid=12347,fd=6))
LISTEN  0       128      0.0.0.0:9000          0.0.0.0:*
"""


def test_parse_ss_parses_linux_output_incl_ipv6_and_missing_process():
    ls = parse_ss(SS_SAMPLE)
    assert len(ls) == 4
    assert ls[0] == {"port": 3000, "pid": 12345, "name": "node", "address": "0.0.0.0", "protocol": "tcp", "family": "ipv4"}
    assert ls[2] == {"port": 8080, "pid": 12347, "name": "nginx", "address": "[::]", "protocol": "tcp", "family": "ipv6"}
    assert ls[3] == {"port": 9000, "pid": None, "name": None, "address": "0.0.0.0", "protocol": "tcp", "family": "ipv4"}


# ----- parse_netstat_linux --------------------------------------------------

NETSTAT_LINUX_SAMPLE = """Proto Recv-Q Send-Q Local Address   Foreign Address   State    PID/Program name
tcp   0      128    0.0.0.0:3000    0.0.0.0:*         LISTEN   12345/node
tcp   0      128    127.0.0.1:5432  0.0.0.0:*         LISTEN   12346/python
tcp6  0      128    :::8080         :::*              LISTEN   12347/nginx
"""


def test_parse_netstat_linux_parses_output():
    ls = parse_netstat_linux(NETSTAT_LINUX_SAMPLE)
    assert len(ls) == 3
    assert ls[0] == {"port": 3000, "pid": 12345, "name": "node", "address": "0.0.0.0", "protocol": "tcp", "family": "ipv4"}
    assert ls[2] == {"port": 8080, "pid": 12347, "name": "nginx", "address": "::", "protocol": "tcp", "family": "ipv6"}


# ----- parse_netstat_windows ------------------------------------------------

NETSTAT_WIN_SAMPLE = """Active Connections

  Proto  Local Address     Foreign Address   State       PID
  TCP    0.0.0.0:3000      0.0.0.0:0         LISTENING   12345
  TCP    127.0.0.1:5432    0.0.0.0:0         LISTENING   12346
  TCP    [::]:8080         [::]:0            LISTENING   12347
"""


def test_parse_netstat_windows_parses_output_name_stays_none():
    ls = parse_netstat_windows(NETSTAT_WIN_SAMPLE)
    assert len(ls) == 3
    assert ls[0] == {"port": 3000, "pid": 12345, "name": None, "address": "0.0.0.0", "protocol": "tcp", "family": "ipv4"}
    assert ls[2] == {"port": 8080, "pid": 12347, "name": None, "address": "[::]", "protocol": "tcp", "family": "ipv6"}


# ----- parse_listeners dispatch --------------------------------------------

def test_parse_listeners_dispatches_by_source():
    assert len(parse_listeners(LSOF_SAMPLE, "lsof")) == 5
    assert len(parse_listeners(SS_SAMPLE, "ss")) == 4
    with pytest.raises(ValueError):
        parse_listeners("", "nope")


# ----- dedup_listeners ------------------------------------------------------

def test_dedup_collapses_same_port_pid_family():
    ls = parse_lsof(LSOF_SAMPLE)
    dup = ls + [dict(ls[0])]
    assert len(dedup_listeners(dup)) == len(ls)


def test_dedup_keeps_distinct_families_on_same_port():
    ls = dedup_listeners(parse_lsof(LSOF_SAMPLE))
    on59505 = [l for l in ls if l["port"] == 59505]
    assert len(on59505) == 2  # ipv4 + ipv6, same pid


# ----- select_by_port -------------------------------------------------------

def test_select_by_port_filters_and_sorts_by_pid():
    ls = dedup_listeners(parse_lsof(LSOF_SAMPLE))
    on32222 = select_by_port(ls, 32222)
    assert len(on32222) == 2
    assert [l["family"] for l in on32222] == ["ipv4", "ipv6"]
    assert select_by_port(ls, 9999) == []


def test_select_by_port_rejects_bad_port():
    with pytest.raises(ValueError):
        select_by_port([], "nope")


# ----- unique_pids ----------------------------------------------------------

def test_unique_pids_dedups_and_sorts():
    ls = dedup_listeners(parse_lsof(LSOF_SAMPLE))
    on32222 = select_by_port(ls, 32222)
    assert unique_pids(on32222) == [2529]  # both families, one pid
    assert unique_pids([{"pid": 3}, {"pid": 1}, {"pid": 1}]) == [1, 3]
    assert unique_pids([{"pid": None}]) == []


# ----- format_table ---------------------------------------------------------

def test_format_table_empty_is_empty_string():
    assert format_table([]) == ""


def test_format_table_renders_header_separator_rows():
    ls = dedup_listeners(parse_lsof(LSOF_SAMPLE))
    table = format_table(select_by_port(ls, 32222))
    assert "PORT" in table
    assert "----" in table
    assert "32222" in table
    assert "OrbStack" in table
    assert len(table.split("\n")) == 4  # header + sep + 2 rows
