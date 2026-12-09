# Formal Verification of TCP with UPPAAL

> Timed-automata model of the **Transmission Control Protocol** (RFC 9293), verified with **UPPAAL 5.0**. The project checks general behavioural properties, models two CVE-documented attacks (**SYN Flood** and **RST Injection**) and studies their countermeasures (**SYN Cookies** and **Challenge ACK / RFC 5961**).

| | |
|---|---|
| **Module** | Security of IoT protocols and distributed systems |
| **Supervisor** | Mme Amina Jandoubi |
| **Institution** | Faculté des Sciences de Tunis — academic year 2025–2026 |
| **Authors** | Yemen Taoufiq Mahmoud, Yomna Hlaili, Youssef Jbeniani |
| **Specification** | RFC 9293 (IETF, August 2022), with RFC 793, 6298, 4987, 5961 |
| **Tool** | UPPAAL 5.0 (UPPAAL-SMC suggested as future work) |

---

## Table of contents

1. [Project goals](#1-project-goals)
2. [Repository contents](#2-repository-contents)
3. [Requirements and how to run](#3-requirements-and-how-to-run)
4. [The model](#4-the-model)
5. [Queries and results](#5-queries-and-results)
6. [Attacks](#6-attacks)
7. [Countermeasures](#7-countermeasures)
8. [Abstractions and limits](#8-abstractions-and-limits)
9. [Known issues: report vs. model file](#9-known-issues-report-vs-model-file)
10. [Future work](#10-future-work)
11. [Team and references](#11-team-and-references)

---

## 1. Project goals

1. Build a formal model of TCP as a **network of timed automata**.
2. Verify general properties: deadlock freedom, reachability, safety, liveness.
3. Model **two attacks from the CVE database** and verify them formally:
   - a *specification-level* weakness: **SYN Flood** (CVE-1999-0116, RFC 4987);
   - an *implementation-level* weakness: **RST Injection** (CVE-2004-0230).
4. Propose countermeasures and check their effect in the model.

---

## 2. Repository contents

```
.
├── projet_securit.xml            # UPPAAL model: templates, system, queries
├── Rapport_Projet_securit.pdf    # Full project report (French, 15 pages)
└── README.md                     # This file
```

`projet_securit.xml` contains the global declarations, four templates (`Client`, `Server`, `Attacker_SYN`, `Attacker_RST`), the system declaration and the saved queries.

---

## 3. Requirements and how to run

**Requirement:** UPPAAL 5.0 (free for academic use), from <https://uppaal.org>.

### In the UPPAAL GUI

1. **File → Open** and select `projet_securit.xml`.
2. **Editor** tab: browse the templates and the global declarations.
3. **Simulator** tab: step through the model; useful to watch the handshake, the SYN flood and the RST injection.
4. **Verifier** tab: select a query and click **Check**. Green = *Property is satisfied*, red = *not satisfied*.

### From the command line (optional)

The UPPAAL distribution includes the `verifyta` model checker:

```bash
verifyta projet_securit.xml          # runs the queries saved in the model
```

> The command-line run was not tested while writing this README. The results below are the ones reported in the project report (Figures 3, 6, 7).

---

## 4. The model

### 4.1 Global declarations (as in the `.xml`)

| Element | Definition |
|---|---|
| Channels | `syn`, `syn_ack`, `ack`, `fin`, `ack_fin`, `fin2`, `ack_fin2` (binary); `rst` (**broadcast**) |
| Variables | `syn_count` (SYN retransmissions), `connection_alive` (1 when established), `rst_injected`, `syn_received_flag` |
| Constants | `MAX_SYN = 3`, `SYN_TIMEOUT = 10`, `TIME_WAIT_DUR = 10` |
| Clock | `c` (a single **global** clock) |
| Server-local | `queue`, `MAX_QUEUE = 5`, `queue_full` |

### 4.2 Client (active opener)

```mermaid
stateDiagram-v2
    [*] --> CLOSED
    CLOSED --> SYN_SENT: syn! [syn_count < MAX_SYN]
    SYN_SENT --> SYN_SENT: syn! [timeout, retries left]
    SYN_SENT --> CLOSED: [timeout, syn_count >= MAX_SYN]
    SYN_SENT --> ACK_on_the_way: syn_ack?
    ACK_on_the_way --> ESTABLISHED: ack! / connection_alive = 1
    ACK_on_the_way --> CLOSED: [c >= SYN_TIMEOUT]
    ESTABLISHED --> FIN_WAIT_1: fin! / connection_alive = 0
    ESTABLISHED --> CLOSED: rst? / connection_alive = 0
    FIN_WAIT_1 --> FIN_WAIT_2: ack_fin?
    FIN_WAIT_2 --> SENDING_ACK: fin2?
    SENDING_ACK --> TIME_WAIT: ack_fin2!
    TIME_WAIT --> CLOSED: [c >= TIME_WAIT_DUR]
```

Invariants: `SYN_SENT: c <= SYN_TIMEOUT`, `TIME_WAIT: c <= TIME_WAIT_DUR`.

### 4.3 Server (passive opener)

```mermaid
stateDiagram-v2
    [*] --> LISTEN
    LISTEN --> SYN_RECEIVED: syn? [queue < MAX_QUEUE] / queue++
    LISTEN --> LISTEN: syn? [queue >= MAX_QUEUE] / queue_full = true
    SYN_RECEIVED --> SYN_ACK_SENT: syn_ack!
    SYN_RECEIVED --> LISTEN: [c >= SYN_TIMEOUT]
    SYN_ACK_SENT --> ESTABLISHED: ack? / queue--, connection_alive = 1
    SYN_ACK_SENT --> LISTEN: [c >= SYN_TIMEOUT]
    ESTABLISHED --> CLOSE_WAIT: fin?
    ESTABLISHED --> LISTEN: rst? / queue = 0
    CLOSE_WAIT --> LAST_ACK: ack_fin!
    LAST_ACK --> FIN_SENT: fin2!
    FIN_SENT --> CLOSED: ack_fin2?
    CLOSED --> LISTEN
```

The counter `queue` represents the **half-open connection backlog**; it is what makes the SYN Flood expressible.

### 4.4 Attacker templates

| Template | Locations | Behaviour |
|---|---|---|
| `Attacker_SYN` | `IDLE → FLOODING → SUCCESS` | Sends `syn!` repeatedly without ever completing a handshake; `FLOOD_LIMIT = 5` abstracts queue exhaustion. |
| `Attacker_RST` | `WAIT → OBSERVED → INJECTING → SUCCESS` | Waits for `connection_alive == 1`, lets its clock `a` reach 1, then sends `rst!` and sets `rst_injected := true`. |

### 4.5 System declaration

```
Client_inst = Client();           Server_inst = Server();
Attacker_SYN_inst = Attacker_SYN();   Attacker_RST_inst = Attacker_RST();
system Client_inst, Server_inst, Attacker_SYN_inst, Attacker_RST_inst;
```

---

## 5. Queries and results

Results come from the screenshots in the report. Status "in .xml" tells you whether the query is saved in `projet_securit.xml`.

### 5.1 Nominal model (no attack needed)

| # | Query | Meaning | Reported | In .xml |
|---|---|---|---|---|
| Q1 | `A[] not deadlock` | No deadlock | satisfied | yes |
| Q2 | `E<> Client_inst.ESTABLISHED and Server_inst.ESTABLISHED` | Connection can be established | satisfied | yes |
| Q3 | `E<> Client_inst.CLOSED and Server_inst.LISTEN` | Clean return to initial state | satisfied | yes |
| Q4 | `E<> Client_inst.TIME_WAIT` | TIME_WAIT reachable | satisfied | yes |
| Q5, Q6 | liveness (`A<>`, `-->`) | Mentioned in the report | not shown | **no** |

### 5.2 SYN Flood

| # | Query | Reported | In .xml |
|---|---|---|---|
| Q7 | `E<> Attacker_SYN_inst.SUCCESS` | satisfied | yes |
| Q8 | `E<> Server_inst.queue_full` | satisfied | yes |
| Q9 | `E<> Attacker_SYN_inst.SUCCESS and Client_inst.SYN_SENT and Server_inst.queue_full` | satisfied | yes |
| Q10 | `E<> Server_inst.queue_full and Client_inst.CLOSED` | satisfied | yes |

### 5.3 RST Injection

| # | Query | Reported | In .xml |
|---|---|---|---|
| Q11 | `E<> Attacker_RST_inst.SUCCESS` | satisfied | yes |
| Q12 | `E<> rst_injected and Client_inst.CLOSED and Server_inst.LISTEN` | satisfied | yes |
| Q13 | `E<> rst_injected and not Client_inst.FIN_WAIT_1` | satisfied | yes |

---

## 6. Attacks

### 6.1 SYN Flood — CVE-1999-0116 (specification-level)

The three-way handshake forces the server to allocate state (a TCB) as soon as a SYN arrives, before the client proves it is real. An attacker sending many SYNs with spoofed sources fills the backlog, and legitimate clients are refused. RFC 9293 (SYN-RECEIVED handling, section 3.10.7) keeps this behaviour from RFC 793, so the weakness is structural. In the model, `queue` reaching `MAX_QUEUE` sets `queue_full`.

### 6.2 RST Injection — CVE-2004-0230 (implementation-level)

Early implementations accepted a RST whose sequence number fell anywhere in the receive window (up to 65 535 values), so an off-path attacker who knows the 4-tuple could guess it and kill a connection (notably BGP sessions). In the model, `Attacker_RST` broadcasts `rst!` while the connection is alive, which sends the Client to `CLOSED` and the Server to `LISTEN` without the FIN exchange.

---

## 7. Countermeasures

The report describes two countermeasures and their validation queries.

| Attack | Countermeasure | Modelling idea | Validation queries (expected) |
|---|---|---|---|
| SYN Flood | **SYN Cookies** (RFC 4987) | Global `bool syn_cookie_enabled`; when true, the server no longer increments `queue` on SYN | QC1 `E<> Attacker_SYN_inst.SUCCESS and Server_inst.queue_full` → *not satisfied*; QC2 `E<> Client_inst.ESTABLISHED and Server_inst.ESTABLISHED` → *satisfied* |
| RST Injection | **Challenge ACK** (RFC 5961, in RFC 9293) | Global `bool rfc5961_enabled`; new `CHALLENGING` state in the Client, off-path RST is rejected | QC3 `E<> Attacker_RST_inst.SUCCESS and rst_injected` → *not satisfied*; QC4 `A[] (rst_injected and rfc5961_enabled) imply Client_inst.ESTABLISHED` → *satisfied* |

> **Important:** these modifications and queries (`syn_cookie_enabled`, `rfc5961_enabled`, `CHALLENGING`, QC1–QC4) are **not present** in `projet_securit.xml`; the file contains the nominal-plus-attackers model only. See [section 9](#9-known-issues-report-vs-model-file) before submitting.

---

## 8. Abstractions and limits

- **Time is abstract.** Real timers (SYN timeout ≈ 1 s, MSL 60–120 s) are replaced by small integers (`SYN_TIMEOUT`, `TIME_WAIT_DUR`). This is acceptable because the goal is behavioural (ordering of states), not performance.
- **Not modelled:** retransmission timer (RTO), congestion control (RFC 5681), SACK (CVE-2019-11477), throughput and latency, sequence numbers and windows.
- **Attackers are abstract**: no IP spoofing, no sequence-number guessing probability; those are represented by nondeterministic synchronisation.
- Verification is **exhaustive over the model**, so results hold for all executions of the model, not of real TCP stacks.

---

## 9. Known issues: report vs. model file

These points come from reading `projet_securit.xml` against the report. I could not run UPPAAL in this environment, so they come from reading the model, not from re-running it. Check them in the Verifier before the defence.

### 9.1 Countermeasures are in the report but not in the `.xml`

The file has no `syn_cookie_enabled`, `rfc5961_enabled`, `CHALLENGING` state or QC1–QC4. Either add them (a second model file, e.g. `projet_securit_countermeasures.xml`, is the cleanest) or state in the report that they are described but not included.

### 9.2 Liveness queries Q5 and Q6 are missing

The report says Q1–Q6 were verified and that liveness (Q5) confirms the model, but the `.xml` has no `A<>` or `-->` query, and Figure 3 shows only four queries. Add them (for example `A<> Client_inst.CLOSED`) and report the real result. Liveness can fail on models with loops such as `SYN_SENT → CLOSED → SYN_SENT`, so do not assume it holds.

### 9.3 Parameters differ between report and model

| Item | Report | `.xml` |
|---|---|---|
| `SYN_TIMEOUT` | 5 | **10** |
| `rst` channel | `chan rst` | `broadcast chan rst` |
| Server timer | local clock `s` | global clock `c` |

The `broadcast` is needed so that one `rst!` reaches both Client and Server, so the report should say so.

### 9.3b The clock `c` is shared

`c` is a single global clock, reset by both Client and Server. A reset by one automaton changes the timeouts seen by the other, which can create or hide behaviours. Declaring a local clock in each template is the usual fix.

### 9.4 Queue handling on timeouts

On `SYN_RECEIVED → LISTEN` and `SYN_ACK_SENT → LISTEN` (timeouts) the model does not decrement `queue`. A half-open slot is therefore never released, so `queue_full` may be reachable by repeated timeouts even without a real flood. Test it by removing `Attacker_SYN_inst` from the system line and re-running Q8 and Q10. If they are still satisfied, the SYN Flood result does not show the effect of the attacker.

### 9.5 Weak queries

- **Q13** (`rst_injected and not Client_inst.FIN_WAIT_1`) is almost trivially true: `rst_injected` can only be set while the connection is established, so the Client cannot be in `FIN_WAIT_1` at that time. It does not prove much about bypassing the normal closing.
- **Q8 / Q10** are reachability properties; they show the saturation is possible, not that a *legitimate* client is denied service. A stronger property would be that a Client in `SYN_SENT` can never reach `ESTABLISHED` once `queue_full` holds, using a model where the client's SYN is actually refused.

### 9.6 Smaller report issues

- Table of contents page numbers for sections 7–10 are wrong (`0`, `3`, `4`, `1`).
- The Client table shows `ack_fin2!?`; the model uses `ack_fin2!`.
- The Server transition table uses `s := 0` and `queue := 0`, which differ from the model (`c`, no queue reset on `SYN_ACK_SENT → LISTEN`).

---

## 10. Future work

- Add the countermeasure model and the missing liveness queries (section 9).
- Use **UPPAAL-SMC** to estimate attack success probability under packet loss and random attacker behaviour.
- Model sequence numbers and the receive window to represent RST Injection faithfully.
- Add SACK (CVE-2019-11477) and congestion control.

---

## 11. Team and references

| Member | Responsibilities (from the report) |
|---|---|
| Yemen | RFC 9293 reading, behaviour extraction, UPPAAL Client/Server templates and global declarations |
| Yomna | Property verification and CTL queries, countermeasures, validation, report writing |
| Youssef | Attack modelling (SYN Flood and RST automata) |

**References**

- RFC 9293 — *Transmission Control Protocol (TCP)*, IETF, August 2022
- RFC 793 — *Transmission Control Protocol*, 1981
- RFC 6298 — *Computing TCP's Retransmission Timer*, 2011
- RFC 4987 — *TCP SYN Flooding Attacks and Common Mitigations*, 2007
- RFC 5961 — *Improving TCP's Robustness to Blind In-Window Attacks*, 2010
- CVE-1999-0116 (SYN Flood), CVE-2004-0230 (RST Injection)
- G. Behrmann, A. David, K. G. Larsen — *A Tutorial on UPPAAL*, 2004
