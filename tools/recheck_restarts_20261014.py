"""Candidate public metadata check: standard library, read-only, no science.

Hashes CSV bytes for integrity when explicitly selected; never parses CSV rows.
No RNG, IDP, solver, imported research code, subprocess, network or old helpers.
Exact real-schema bindings must be reviewed after evaluation closure.
"""
import argparse
import hashlib
import json
from pathlib import Path

MANIFEST = "provenance/file_hashes.json"
UPDATE = "provenance/restarts_20261014_update.json"
BASELINE_COUNT = 1241
BASELINE_SHA = "333bfa7e93ff21cc253e3e0cbe402d87b37b7dbe2e79b3a94d1a297baa7230e7"
DOCUMENTS = {"README.md", "docs/STATUS.md", "docs/CONTEXT_FOR_CLAUDE.md"}


def need(condition, message):
    if not condition:
        raise ValueError(message)


def safe(root, name):
    need(isinstance(name, str) and name and not Path(name).is_absolute()
         and ".." not in Path(name).parts, "Unsafe metadata path")
    result = (root / name).resolve()
    need(result.is_relative_to(root), "Metadata path escapes repository")
    return result


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def pointer(value, field):
    need(isinstance(field, str) and field.startswith("/"), "Use explicit JSON pointers")
    for part in field[1:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        value = value[int(part)] if isinstance(value, list) else value[part]
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    args = parser.parse_args()
    root = Path(args.root).resolve()
    cache = {}

    def load(name):
        need(name.endswith(".json"), "Only selected JSON metadata may be decoded")
        if name not in cache:
            cache[name] = json.loads(safe(root, name).read_text(encoding="utf-8"))
        return cache[name]

    update, current = load(UPDATE), load(MANIFEST)
    need(update["schema_version"] == 1 and update["publication"] == "restarts_20261014", "Unknown publication schema")
    archive = safe(root, update["baseline_archive"])
    need(sha(archive) == update["baseline_manifest_sha256"] == BASELINE_SHA, "Original checksum bytes differ")
    prior = load(update["baseline_archive"])
    need(len(prior) == update["baseline_manifest_count"] == BASELINE_COUNT, "Original checksum count differs")
    need(set(update["allowed_prior_changes"]) == DOCUMENTS, "Unexpected mutable prior path")
    added = set(update["new_manifest_paths"])
    need(not (added & set(prior)) and set(current) == set(prior) | added, "Checksum path set drift")
    for name, old_digest in prior.items():
        if name not in DOCUMENTS:
            need(current[name] == old_digest, "Frozen checksum changed: " + name)
    for name in added | DOCUMENTS:
        need(sha(safe(root, name)) == current[name], "New/document checksum mismatch: " + name)
    entries = [json.loads(line) for line in safe(root, update["inventory"]).read_text(encoding="utf-8").splitlines() if line]
    included, references, sources = {}, {}, set()
    for entry in entries:
        need(entry["source_path"] not in sources, "Duplicate inventory source")
        sources.add(entry["source_path"])
        if entry["disposition"] == "included":
            name = entry["repository_path"]
            need(name not in included and name in added, "Included path missing or repeated")
            need(entry["rights"] in ("own", "redistributable") and entry["rights_evidence"]
                 and entry["privacy_approved"] is True, "Rights/privacy record missing")
            file = safe(root, name)
            need(file.stat().st_size == entry["bytes"] and current[name] == entry["sha256"], "Selected hash/size differs")
            included[name] = entry
        else:
            need(entry["disposition"] in ("reference_only", "excluded")
                 and entry["repository_path"] is None and entry["reason"], "Invalid reference/exclusion")
            references[entry["source_path"]] = entry["sha256"]
    expected_added = set(included) | {update["baseline_archive"], update["inventory"], UPDATE}
    need(added == expected_added, "Unlisted new destination")
    need(update["helper"] in included and current[update["helper"]] == update["helper_sha256"], "Metadata helper changed")
    expected_hashes = dict(current)
    expected_hashes.update(references)
    roles = set()
    for binding in update["bindings"]:
        name = binding["repository_path"]
        need(name in included and current[name] == binding["sha256"], "Audited metadata not bound to selection")
        value = load(name)
        roles.add(binding["role"])
        for field, expected in binding.get("equals", {}).items():
            actual = pointer(value, field)
            need(type(actual) is type(expected) and actual == expected, "Audited field differs: " + name + field)
        for field, target in binding.get("hash_fields", {}).items():
            need(target in expected_hashes and pointer(value, field) == expected_hashes[target], "Audited hash link differs")
    need({"manifest", "evaluation", "closure", "independent_audit"} <= roles, "Closed scientific chain incomplete")
    for link in update.get("metadata_links", []):
        need(link["left_path"] in included and link["right_path"] in included, "Cross-link outside selected metadata")
        left = pointer(load(link["left_path"]), link["left_pointer"])
        right = pointer(load(link["right_path"]), link["right_pointer"])
        need(type(left) is type(right) and left == right, "Audited metadata cross-link differs")
    for resource in update.get("prior_resources", []):
        name = resource["repository_path"]
        need(name in prior and prior[name] == resource["sha256"] and sha(safe(root, name)) == resource["sha256"], "Prior public resource differs")
    need(all(update[k] == 0 for k in ("new_IDP", "new_RNG", "new_solver_runs", "CSV_rows_replayed")), "Publication-only scope differs")
    print(json.dumps({"status": "passed_metadata_integrity_only", "original_manifest_entries": len(prior),
                      "selected_included_files": len(included), "new_manifest_entries": len(current),
                      "audited_binding_roles": sorted(roles), "new_IDP": 0, "new_RNG": 0,
                      "new_solver_runs": 0, "CSV_rows_replayed": 0,
                      "scope": "Exact bytes and reviewed recorded metadata; no independent numerical or trajectory audit"}, indent=2))


if __name__ == "__main__":
    main()
