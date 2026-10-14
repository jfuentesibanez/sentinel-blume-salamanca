"""Prospective independent B/R record replay, using saved bytes only.

No runner, scorer, RNG, plaintext or truth module is imported. The first and
last charged records are returned as numerical-reference samples but are never
evaluated here. One audit attempt has a separate 120-second read-only clock;
it cannot reopen the scientific generation, search or reference clock.
"""
from pathlib import Path
import csv
import hashlib
import json
import math
import time

ROOT = Path(__file__).resolve().parents[3]
HERE = ROOT / "work/crypto_escape_20261014"
REVIEW = Path(__file__).resolve().parent
FIELDS = ["call", "phase", "epoch", "sweep", "move_index", "move_kind",
          "base_numerator", "numerator", "base_numeric", "candidate_numeric",
          "improves_base", "archive_changed"]
ALLOWED_STOPS = {"converged", "pool_exhausted", "sweep_limit", "call_limit", "time_limit"}


def need(condition, message):
    if not condition:
        raise ValueError(message)


def deadline(end):
    need(time.monotonic() < end, "Independent 120-second audit limit exhausted")


def digest(path, end=None):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1048576), b""):
            if end is not None:
                deadline(end)
            h.update(block)
    return h.hexdigest()


def load(path):
    return json.loads(Path(path).read_text())


def safe(path):
    result = (ROOT / path).resolve()
    need(result.is_relative_to(HERE.resolve()), "Saved record path outside new experiment")
    need(not result.is_relative_to((HERE / "sealed_truth").resolve()),
         "Independent record audit must not open truth or plant outputs")
    return result


def integer(value, label):
    need(type(value) is int, f"{label} must be an integer, not bool/float")
    return value


def permutation(values):
    need(len(values) == 25 and all(type(x) is int for x in values) and
         sorted(values) == list(range(25)), "Invalid numeric permutation")
    return tuple(values)


def key(text, separator=":"):
    return permutation(list(map(int, text.split(separator) if separator else text.split())))


def fresh(path, data):
    with Path(path).open("x") as stream:
        stream.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def replay(profile, run, moves, end):
    deadline(end)
    need(run["profile_id"] == profile["profile_id"] and run["category"] == profile["category"],
         "Run/profile identity differs")
    need(run["status"] == "completed" and run["returncode"] == 0 and
         run["guard_stop"] is None and run["cost_uncertain"] is False,
         "Failed, guard-stopped or uncertain route cannot be certified")
    need(profile["category"] in ("main", "positive_control") and
         profile["privileged"] is (profile["category"] == "positive_control"),
         "Category/privileged flag differs")
    policy = profile["policy"]
    need(policy in ("B", "R"), "Unknown policy")
    paths = {name: safe(profile[name]) for name in
             ("pool_path", "csv_path", "summary_path", "calls_path")}
    hashes = {name: digest(path, end) for name, path in paths.items()}
    need(hashes["pool_path"] == profile["pool_sha256"] == run["pool_sha256"], "Pool hash differs")
    for name in ("csv_path", "summary_path", "calls_path"):
        need(hashes[name] == run[name.replace("_path", "_sha256")], f"{name} hash differs")
    s = load(paths["summary_path"])
    need(s == run["summary"] and s["mode"] == "escape_restart_comparison" and
         s["policy"] == policy, "Unexpected or inconsistent saved summary")
    need((s["w1"], s["w2"], s["lengths"], s["convention"], s["source_moves"]) ==
         (20, 25, [615, 160], 0, 16649), "Geometry or catalogue size differs")
    cap = integer(profile["max_calls"], "Profile cap")
    limit = integer(profile["max_sweeps"], "Profile sweep limit")
    expected = (166500, 10) if profile["category"] == "main" else (16650, 1)
    need((cap, limit) == expected and (s["call_limit"], s["sweep_limit"]) == expected,
         "Reserved profile budget differs")
    need(profile["soft_seconds"] == s["seconds_limit"] == 30 and
         profile["hard_seconds"] == 40, "Reserved profile time limits differ")
    duration = s["seconds"]
    need(type(duration) in (int, float) and math.isfinite(duration) and duration >= 0,
         "Invalid saved duration")
    scale = integer(s["scale"], "Scale")
    den = integer(s["denominator"], "Denominator")
    bound = integer(s["checked_absolute_numerator_bound"], "Numerator bound")
    need(scale > 0 and den == scale * (615 // 20 + 160 // 20) * 20 and bound >= 0,
         "Invalid exact denominator, scale or bound")
    pool = [key(line, None) for line in paths["pool_path"].read_text().splitlines()]
    need(len(pool) == (1 if policy == "B" else 10) == s["pool_size"] and
         permutation(s["initial_numeric"]) == pool[0], "Saved pool shape or initial key differs")
    current, value, epoch, count = pool[0], None, 0, 0
    top, seen, events, accepts, restarts = {}, {}, [], [], []
    first_sample = last_sample = None
    active = None
    ready = False
    starts = 0

    def close_sweep():
        nonlocal current, value, active, ready
        if active is None:
            return
        complete = active["proposals"] == len(moves)
        improved = complete and (active["best_num"] - active["base_num"]) * 10**12 > den
        old, base = active["base_num"], active["base"]
        if improved:
            accepts.append(dict(call=count, selected_call=active["best_call"], epoch=epoch,
                                sweep=active["number"], move_index=active["best_index"],
                                from_numeric=list(base), to_numeric=list(active["best"]),
                                from_numerator=old, to_numerator=active["best_num"]))
            current, value = active["best"], active["best_num"]
        events.append(dict(sweep=active["number"], epoch=epoch, start_call=active["start_call"],
                           end_call=count, proposals=active["proposals"], complete=complete,
                           start_numeric=list(base), final_numeric=list(current),
                           start_numerator=old, final_numerator=value,
                           improvement_accepted=improved, selected_call=active["best_call"],
                           selected_move_index=active["best_index"], selected_numerator=active["best_num"],
                           convergence_observed=complete and not improved, partial_best_admitted=False))
        ready = complete and improved
        active = None

    with paths["csv_path"].open(newline="") as stream:
        reader = csv.DictReader(stream)
        need(reader.fieldnames == FIELDS, "CSV schema differs")
        for row in reader:
            if count % 256 == 0:
                deadline(end)
            need(None not in row and all(v is not None for v in row.values()), "Malformed CSV row")
            n, sn, ep = int(row["call"]), int(row["sweep"]), int(row["epoch"])
            mi, kind = int(row["move_index"]), int(row["move_kind"])
            num, base_num = int(row["numerator"]), int(row["base_numerator"])
            candidate, base = key(row["candidate_numeric"]), key(row["base_numeric"])
            need(n == count + 1 <= cap and abs(num) <= bound and abs(base_num) <= bound,
                 "Call sequence, cap or numerator bound differs")
            need(row["improves_base"] in ("0", "1") and row["archive_changed"] in ("0", "1"),
                 "CSV boolean is not literal 0/1")
            phase = row["phase"]
            if phase in ("initial", "restart"):
                if phase == "initial":
                    need(count == 0 and starts == 0 and (ep, sn) == (0, 0) and candidate == pool[0],
                         "Missing, repeated or incorrect initial record")
                else:
                    need(active is not None, "Restart without a preceding scored sweep")
                    close_sweep()
                    last = events[-1]
                    need(policy == "R" and last["complete"] and last["convergence_observed"] and
                         sn == last["sweep"] < limit and ep == epoch + 1 < len(pool) and
                         candidate == pool[ep], "Restart violates convergence, order, pool or sweep cap")
                    restarts.append(dict(call=n, after_sweep=sn, epoch=ep,
                                         from_numeric=list(current), from_numerator=value,
                                         to_numeric=list(candidate), to_numerator=num))
                    epoch = ep
                need(mi == 0 and kind == -1 and base == candidate and base_num == num and
                     row["improves_base"] == "0", "Initial/restart row fields differ")
                current, value = candidate, num
                ready = True
                starts += 1
            else:
                need(phase == "proposal" and starts > 0 and ep == epoch, "Unknown phase or epoch")
                if active is not None and sn != active["number"]:
                    close_sweep()
                if active is None:
                    need(ready and sn == len(events) + 1 <= limit,
                         "Sweep continued after a partial/converged sweep or exceeded the cap")
                    active = dict(number=sn, base=current, base_num=value, start_call=count,
                                  proposals=0, best=current, best_num=value, best_call=0, best_index=0)
                    ready = False
                need(sn == active["number"] and base == active["base"] and base_num == active["base_num"],
                     "Proposal does not use its fixed sweep anchor")
                need(mi == active["proposals"] + 1 <= len(moves), "Source movement order differs")
                move = moves[mi - 1]
                need(kind == move["kind"] and candidate == tuple(base[j] for j in move["p"]),
                     "Saved proposal is not its source movement")
                need((row["improves_base"] == "1") == ((num - base_num) * 10**12 > den),
                     "Exact rational EPS decision differs")
                active["proposals"] += 1
                if num > active["best_num"]:
                    active.update(best=candidate, best_num=num, best_call=n, best_index=mi)
            need(candidate not in seen or seen[candidate] == num,
                 "Repeated key changed numerator, including a previously pruned key")
            seen[candidate] = num
            before = list(top.items())
            top[candidate] = num
            top = dict(sorted(top.items(), key=lambda x: (-x[1], x[0]))[:5])
            need((row["archive_changed"] == "1") == (before != list(top.items())),
                 "Archive change differs from global distinct top5")
            count = n
            sample = dict(call=n, numeric=list(candidate), numerator=num)
            if first_sample is None:
                first_sample = sample
            last_sample = sample
        close_sweep()

    markers = 0
    with paths["calls_path"].open() as stream:
        for line in stream:
            if markers % 1024 == 0:
                deadline(end)
            markers += 1
            need(line == f"@calls 0 {markers}\n", "Backend marker sequence differs")
    need(count == markers == integer(s["calls"], "Summary calls") ==
         integer(s["backend_exact_calls"], "Backend calls") ==
         integer(run["backend_marker_calls"], "Manifest marker count"), "Call accounts differ")
    need(run["exact_calls_started_lower"] == run["exact_calls_started_upper"] ==
         run["complete_marker_prefix"] == count, "Successful route call bounds differ")
    need(s["backend_legacy_calls"] == 0, "Legacy calls occurred")
    need(permutation(s["final_numeric"]) == current and s["final_numerator"] == value,
         "Final state differs from replay")
    need(s["sweep_events"] == events and s["accept_events"] == accepts and
         s["restart_events"] == restarts, "Saved transition events differ from replay")
    need(all(type(e[name]) is bool for e in s["sweep_events"] for name in
             ("complete", "improvement_accepted", "convergence_observed", "partial_best_admitted")),
         "Saved sweep-event boolean is not a boolean")
    need(integer(s["full_sweeps"], "Full sweeps") == sum(e["complete"] for e in events) and
         integer(s["partial_sweeps"], "Partial sweeps") == sum(not e["complete"] for e in events) and
         len(events) <= limit, "Full/partial sweep counts differ")
    need(integer(s["restarts"], "Restarts") == len(restarts) and
         integer(s["starts_scored"], "Starts") == starts and
         integer(s["accepted_changes"], "Accepted changes") == len(accepts) and
         integer(s["convergences"], "Convergences") == sum(e["convergence_observed"] for e in events) and
         integer(s["visited_unique"], "Unique visits") == len(seen), "State counters differ")
    need(s["archive"] == [dict(rank=i + 1, numerator=num, numeric=list(k))
                          for i, (k, num) in enumerate(top.items())], "Final global archive differs")
    stop = s["stop_reason"]
    need(stop in ALLOWED_STOPS, "Unknown stop reason")
    last = events[-1] if events else None
    if stop == "call_limit":
        need(count == cap, "Call-limit stop before the reserved cap")
    elif stop == "time_limit":
        need(count < cap and duration >= s["seconds_limit"], "Time stop/count/duration differs")
    elif stop == "converged":
        need(policy == "B" and last is not None and last["complete"] and
             last["convergence_observed"] and last["epoch"] == epoch and count < cap,
             "B convergence stop differs")
    elif stop == "sweep_limit":
        need(len(events) == limit and last["complete"] and count < cap and
             (policy == "R" or not last["convergence_observed"]),
             "Sweep-limit stop differs")
    elif stop == "pool_exhausted":
        need(policy == "R" and last is not None and last["complete"] and
             last["convergence_observed"] and epoch + 1 == len(pool) and
             len(events) < limit and count < cap, "Pool-exhaustion stop differs")
    if last is not None and not last["complete"]:
        need(stop in ("call_limit", "time_limit"), "Partial sweep ended without a physical cut")
    if count == 0:
        need(stop == "time_limit" and not events and not restarts and not top and starts == 0,
             "Unscored route did not stop before its first evaluation")
    deadline(end)
    return dict(profile_id=profile["profile_id"], status="passed", rows=count,
                full_sweeps=sum(e["complete"] for e in events), partial_sweeps=sum(not e["complete"] for e in events),
                restarts=len(restarts), stop_reason=stop, numeric_samples=[first_sample, last_sample],
                hashes=hashes, new_IDP=0, new_RNG=0, truth_read=False)


def main():
    began = time.monotonic()
    end = began + 120
    REVIEW.mkdir(parents=True, exist_ok=True)
    attempt = REVIEW / "records_independent_attempt.json"
    fresh(attempt, dict(status="started", source_sha256=digest(Path(__file__)),
                        read_audit_seconds=120, new_IDP=0, new_RNG=0, truth_read=False))
    try:
        manifest_path = HERE / "manifest.json"
        manifest_sha = digest(manifest_path, end)
        m, plan = load(manifest_path), load(HERE / "plan.json")
        need(m["status"] == "completed" and m["protected_unchanged"] is True and
             len(m["profiles"]) == len(m["runs"]) == 16, "Incomplete scientific execution")
        need(m["plan_sha256"] == digest(HERE / "plan.json", end), "Manifest plan hash differs")
        for field in ("started_unix", "started_monotonic", "deadline_unix", "deadline_monotonic",
                      "ended_unix", "ended_monotonic"):
            need(type(m[field]) in (int, float) and math.isfinite(m[field]),
                 "Invalid scientific clock field")
        need(m["deadline_unix"] == m["started_unix"] + 600 and
             m["deadline_monotonic"] == m["started_monotonic"] + 600 and
             m["ended_unix"] <= m["deadline_unix"] and
             m["started_monotonic"] <= m["ended_monotonic"] <= m["deadline_monotonic"],
             "Scientific execution did not preserve or obey its original deadlines")
        own = str(Path(__file__).relative_to(ROOT))
        need(plan["resources"][own] == digest(Path(__file__), end), "Independent auditor was not sealed")
        need([p["profile_id"] for p in m["profiles"]] == plan["run_order"] and
             len({p["profile_id"] for p in m["profiles"]}) == 16, "Reserved run order differs")
        need(plan["total_IDP_ceiling"] == 8 * 166500 + 8 * 16650 + 32 == 1465232 <= 1500000 and
             plan["global_seconds"] == 600 and plan["disk_bytes"] == 536870912,
             "Reserved global ceilings differ")
        moves_path = HERE / "moves.json"
        need(digest(moves_path, end) == plan["resources"][str(moves_path.relative_to(ROOT))],
             "Sealed movement catalogue differs")
        doc = load(moves_path)
        moves = doc["moves"]
        need(doc["width"] == 25 and len(moves) == 16649, "Move catalogue shape differs")
        mappings = set()
        for i, move in enumerate(moves, 1):
            need(move["index"] == i and move["kind"] in (0, 1, 2), "Move index/kind differs")
            mapping = permutation(move["p"])
            need(mapping not in mappings and mapping != tuple(range(25)), "Duplicate or identity source move")
            mappings.add(mapping)
        need(len(m["cases"]) == len(plan["cases"]) == 4 and
             len({c["case_id"] for c in m["cases"]}) == 4, "Case count or identity differs")
        for case, reserved in zip(m["cases"], plan["cases"]):
            deadline(end)
            need(all(case[name] == value for name, value in reserved.items()), "Reserved case metadata differs")
            need(len(case["start_seeds"]) == 10, "Reserved case does not have ten start seeds")
            random_pool = []
            for i, seed in enumerate(case["start_seeds"]):
                generated_path = HERE / "generation" / f'{case["input_id"]}_start{i:02d}.json'
                generated = load(generated_path)
                need(generated["mode"] == "start" and generated["seed"] == seed and
                     generated["streams_started"] == 1 and
                     0 < integer(generated["engine_calls_started"], "Start engine draws") <= 10000,
                     "Saved independent-start generation metadata differs")
                attempts = [a for a in m["generation_attempts"] if a["case_id"] == case["case_id"] and
                            a["mode"] == "start" and a["seed"] == seed]
                need(len(attempts) == 1, "Missing or repeated independent-start invocation")
                attempt = attempts[0]
                need(attempt["status"] == "completed" and attempt["returncode"] == 0 and
                     attempt["guard_stop"] is None and attempt["rng_cost_uncertain"] is False and
                     digest(generated_path, end) == attempt["stdout_sha256"],
                     "Independent-start output hash or execution status differs")
                trace = generated_path.with_suffix(".stderr.txt")
                need(digest(trace, end) == attempt["stderr_sha256"], "Independent-start RNG trace hash differs")
                lines = trace.read_text().splitlines()
                draws = generated["engine_calls_started"]
                need(lines == ["@rng_stream 1"] + [f"@rng_calls {j}" for j in range(1, draws + 1)] and
                     attempt["rng_streams_started"] == attempt["rng_streams_started_lower"] ==
                     attempt["rng_streams_started_upper"] == 1 and
                     attempt["rng_engine_calls_started"] == attempt["rng_engine_calls_started_lower"] ==
                     attempt["rng_engine_calls_started_upper"] == draws,
                     "Independent-start engine markers/JSON/call bounds differ")
                random_pool.append(permutation(generated["numeric"]))
            groups = {}
            for category in ("main", "positive_control"):
                for policy in ("B", "R"):
                    candidates = [p for p in m["profiles"] if p["case_id"] == case["case_id"] and
                                  p["category"] == category and p["policy"] == policy]
                    need(len(candidates) == 1, "Missing or duplicate policy/category pair")
                    profile = candidates[0]
                    expected_model = f'work/phase5_language/{case["window"]["language_model"]}/model.bin'
                    need(profile["model_path"] == expected_model, "Case language and model path differ")
                    need(digest(ROOT / expected_model, end) == plan["resources"][expected_model],
                         "Sealed language-model hash differs")
                    runs = [r for r in m["runs"] if r["profile_id"] == profile["profile_id"]]
                    need(len(runs) == 1, "Missing or duplicate solver invocation")
                    expected_command = [str(HERE / "escape"), str(ROOT / expected_model),
                        *[str(ROOT / x["path"]) for x in case["ciphertext_files"]],
                        str(ROOT / profile["pool_path"]), "20", "25", policy,
                        str(profile["max_calls"]), str(profile["max_sweeps"]),
                        str(profile["soft_seconds"]), str(ROOT / profile["csv_path"]),
                        str(ROOT / profile["summary_path"])]
                    need(runs[0]["command"] == expected_command and
                         runs[0]["cwd"] == str(HERE / "solver_workspace"),
                         "Saved solver invocation differs from the reserved profile and case inputs")
                    groups[category, policy] = [key(line, None) for line in
                        safe(profile["pool_path"]).read_text().splitlines()]
            need(groups["main", "B"] == random_pool[:1] and groups["main", "R"] == random_pool,
                 "Main paired pools differ from all ten reserved generated starts")
            need(groups["positive_control", "B"] == groups["positive_control", "R"][:1] and
                 groups["positive_control", "R"][1:] == random_pool[1:],
                 "Privileged paired first start or reserved random tail differs")
            need(len(case["ciphertext_files"]) == 2, "Ciphertext input count differs")
            for item, length in zip(case["ciphertext_files"], (615, 160)):
                path = safe(item["path"])
                need(digest(path, end) == item["sha256"], "Sealed ciphertext hash differs")
                text = path.read_text().strip()
                need(len(text) == length and all("a" <= x <= "z" for x in text),
                     "Ciphertext input length or alphabet differs")
        results = [replay(p, r, moves, end) for p, r in zip(m["profiles"], m["runs"])]
        main_calls = sum(x["rows"] for x, p in zip(results, m["profiles"]) if p["category"] == "main")
        positive_calls = sum(x["rows"] for x, p in zip(results, m["profiles"]) if p["category"] == "positive_control")
        need(main_calls == m["main_exact_calls"] <= 1332000 and
             positive_calls == m["positive_exact_calls"] <= 133200, "Category cost totals differ")
        need(len(m["generation_attempts"]) == 44 and all(a["status"] == "completed" for a in m["generation_attempts"]),
             "Generation attempt account differs")
        need(sum(a["mode"] == "plant" for a in m["generation_attempts"]) == 4 and
             sum(a["mode"] == "start" for a in m["generation_attempts"]) == 40,
             "Plant/start invocation account differs")
        need(m["RNG_streams_started"] == sum(a["rng_streams_started"] for a in m["generation_attempts"]) == 44 and
             m["RNG_engine_calls_started"] == sum(a["rng_engine_calls_started"] for a in m["generation_attempts"]) and
             all(0 < a["rng_engine_calls_started"] <= 10000 and a["rng_streams_started"] == 1
                 for a in m["generation_attempts"]), "Successful RNG counts differ")
        need(digest(manifest_path, end) == manifest_sha, "Manifest changed during independent replay")
        deadline(end)
        fresh(REVIEW / "records_independent.json", dict(status="passed", manifest_sha256=manifest_sha,
              plan_sha256=digest(HERE / "plan.json", end), source_sha256=digest(Path(__file__), end),
              profiles=results, main_IDP=main_calls, positive_IDP=positive_calls,
              seconds=time.monotonic() - began, new_IDP=0, new_RNG=0, truth_read=False))
    except BaseException as error:
        fresh(REVIEW / "records_independent_failure.json", dict(status="failed_closed_no_retry",
              error=repr(error), seconds=time.monotonic() - began, new_IDP=0, new_RNG=0, truth_read=False))
        raise


if __name__ == "__main__":
    main()
