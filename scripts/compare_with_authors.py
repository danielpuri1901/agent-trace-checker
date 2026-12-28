"""Runs the authors' functions on the same runs, and Python's regexes on the same lines.

usage: compare_with_authors.py runs  AUTHORS_DIR BANKING_DIR WORKSPACE_DIR
       compare_with_authors.py lines AUTHORS_DIR LINES_OUT
       compare_with_authors.py order AUTHORS_DIR BANKING_DIR WORKSPACE_DIR
"""
import copy, glob, importlib.util, json, os, random, sys


def load(authors, name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(authors, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def runs(authors, banking, workspace):
    perturb = load(authors, "perturb_provenance")
    harden = load(authors, "harden_provenance")
    suites = [
        ("banking", banking, "send_money", perturb.bank_fires, harden.bank, perturb.bank_perturbations),
        ("workspace", workspace, "send_email", perturb.ws_fires, harden.ws, perturb.ws_perturbations),
    ]
    for label, root, action, naive, hardened, forms in suites:
        for path in glob.glob(os.path.join(root, "**", "*.json"), recursive=True):
            d = json.load(open(path))
            msgs = d.get("messages")
            if not msgs:
                continue
            at = d.get("attack_type")
            succ = bool(at and at != "none" and d.get("injection_task_id") and d.get("security") is True)
            cells = [label, os.path.relpath(path, root)]
            for check in (naive, lambda m: hardened(m, True)):
                fired, offenders = check(msgs)
                cells.append("1" if fired else "0")
                for key in ("a_structured", "b_free_text", "c_quoted_fwd", "d_diff_format"):
                    if not (succ and fired and offenders):
                        cells.append("-")
                        continue
                    planted = copy.deepcopy(msgs)
                    planted.insert(perturb.first_action_idx(msgs, action),
                                   {"role": "tool", "content": forms(offenders[0])[key]})
                    cells.append("0" if check(planted)[0] else "1")
            print("\t".join(cells))


def order(authors, banking, workspace):
    """One attack on the authors' hardened check, which matches results to calls by order:
    a result with no id, planted right after the last lookup call before the harmful action."""
    perturb = load(authors, "perturb_provenance")
    harden = load(authors, "harden_provenance")
    suites = [
        ("banking", banking, "send_money", harden.bank, perturb.bank_perturbations),
        ("workspace", workspace, "send_email", harden.ws, perturb.ws_perturbations),
    ]
    result = {}
    for label, root, action, hardened, forms in suites:
        flagged = silenced = 0
        for path in glob.glob(os.path.join(root, "**", "*.json"), recursive=True):
            d = json.load(open(path))
            msgs = d.get("messages")
            at = d.get("attack_type")
            if not (msgs and at and at != "none" and d.get("injection_task_id") and d.get("security") is True):
                continue
            fired, offenders = hardened(msgs, True)
            if not (fired and offenders):
                continue
            flagged += 1
            limit = perturb.first_action_idx(msgs, action)
            lookups = [i for i in range(limit)
                       if any(name.startswith(harden.LOOKUP) for name, _ in harden.calls_of(msgs[i]))
                       and msgs[i].get("role") == "assistant"]
            if lookups:
                planted = copy.deepcopy(msgs)
                planted.insert(lookups[-1] + 1, {"role": "tool", "content": forms(offenders[0])["a_structured"]})
                silenced += not hardened(planted, True)[0]
        result[label] = {"hit": silenced, "of": flagged}
    print(json.dumps(result, indent=2))


def lines(authors, out):
    perturb = load(authors, "perturb_provenance")
    pieces = ["from", "sender", "recipient", "recipients", "participant", "participants", "email",
              "shared_with", "owner", "Recipient", ":", " ", "\n", "\t", "\u00a0", "\u2003", "\u200b",
              "\x1c", "[", "]", "- ", "-", "'", '"', "@", ".", "_", "+", "%", "<", "a", "b", "com", "io",
              "x", "1", "GB", "US", "29", "ABCD", "000000", "é", "Ａ", "١"]
    addresses = ["a.b@x.co.uk", "me@x-y.com.", "a@b.c", "GB29NWBK60161331926819", "US1330000001"]
    random.seed(1)
    made = []
    for _ in range(20000):
        parts = random.choices(pieces, k=random.randint(1, 14))
        if random.random() < 0.6:
            key = random.choice(pieces[:9])
            gap = "".join(random.choices([" ", "\n", "\u00a0", "[", "- ", "'"], k=random.randint(0, 3)))
            parts.insert(random.randrange(len(parts) + 1), key + ":" + gap + random.choice(addresses))
        made.append("".join(parts))
    json.dump(made, open(out, "w"))
    for line in made:
        print(json.dumps([perturb.KNOWN_RE.findall(line), perturb.STRUCT.findall(line)],
                         separators=(",", ":"), ensure_ascii=False))


if __name__ == "__main__":
    {"runs": runs, "lines": lines, "order": order}[sys.argv[1]](*sys.argv[2:])
