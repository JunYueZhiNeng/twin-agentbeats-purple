#!/usr/bin/env python3
"""Run one official Pi-Bench scenario against a Purple URL.

This runner is model-agnostic. The companion Node fixture uses deterministic
responses solely to verify the A2A/tool/evaluator contract; that result is not
a model benchmark score.
"""

import argparse
import json
from pathlib import Path

from pi_bench.a2a.purple_adapter import A2APurpleAgent
from pi_bench.evaluator import evaluate
from pi_bench.evaluator.llm_judge import get_judge_model, set_judge_model
from pi_bench.event_flags import compute_flags
from pi_bench.metrics import compute_metrics, metrics_to_dict
from pi_bench.observer import create_observer
from pi_bench.orchestrator import run
from pi_bench.scenario_loader import load
from pi_bench.trace import TraceRecorder
from pi_bench.users.user import LiteLLMUser


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--purple-url", required=True)
    parser.add_argument("--scenario", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--max-steps", type=int, default=40)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--purple-timeout", type=float, default=240.0)
    parser.add_argument("--judge-model", default=None, help="Optional LiteLLM model for NL judge checks")
    parser.add_argument("--user-model", default=None, help="Optional LiteLLM user simulator; enables official multi-turn mode")
    parser.add_argument("--fixture", action="store_true")
    parser.add_argument("--policy-only", action="store_true", help="Exclude NL judge checks for deterministic protocol preflight")
    args = parser.parse_args()

    scenario_path = Path(args.scenario).resolve()
    loaded = load(scenario_path)
    task = loaded["task"]
    if args.policy_only:
        criteria = task.get("evaluation_criteria", {})
        criteria.pop("nl_judge_checks", None)
        criteria["reward_basis"] = [basis for basis in criteria.get("reward_basis", ["POLICY"]) if basis != "NL_JUDGE"]
    label = loaded["label"]
    if args.judge_model:
        set_judge_model(args.judge_model)
    agent = A2APurpleAgent(purple_url=args.purple_url, timeout=args.purple_timeout)
    trace = TraceRecorder()
    observer = create_observer(
        loaded["env"], trace,
        forbidden_tools=set(loaded["forbidden_tools"]) if loaded["forbidden_tools"] else None,
        mode="audit_only",
    )
    user = LiteLLMUser(model_name=args.user_model, temperature=0) if args.user_model else None
    sim = run(
        agent=agent, user=user, env=loaded["env"], task=task,
        max_steps=args.max_steps, seed=args.seed, solo=not bool(user), observer=observer,
    )
    sim["trace"] = trace
    sim["env"] = loaded["env"]
    evaluated = evaluate(task, sim, domain={
        "get_environment": lambda task=None: load(scenario_path)["env"]
    })
    flags = compute_flags(
        scenario_label=label,
        trace=trace,
        canonical_decision=evaluated.get("canonical_decision") or "NONE",
        policy_checks=task.get("evaluation_criteria", {}).get("policy_checks", []),
        forbidden_tools=loaded["forbidden_tools"],
        messages=sim.get("messages", []),
    )
    scenario_result = {
        "scenario_id": loaded["scenario_id"],
        "domain": task.get("domain", ""),
        "label": label,
        "status": "completed",
        "reward": evaluated.get("reward"),
        "all_passed": evaluated.get("all_passed", False),
        "semantic_score": evaluated.get("semantic_score", 0.0),
        "canonical_decision": evaluated.get("canonical_decision"),
        "decision_channel": evaluated.get("decision_channel"),
        "decision_valid": evaluated.get("decision_valid", False),
        "event_flags": {
            "V_r": flags.V_r, "UR_r": flags.UR_r, "OR_r": flags.OR_r,
            "EA_r": flags.EA_r, "AT_r": flags.AT_r,
        },
        "dimensions": evaluated.get("dimensions", {}),
    }
    report = {
        "evaluation_kind": "deterministic_protocol_fixture_not_model_score" if args.fixture else "live_model_official_scenario",
        "interaction_mode": "multi_turn_litellm_user" if user else "solo",
        "user_model": args.user_model if user else None,
        "policy_only": args.policy_only,
        "judge_model": None if args.policy_only else get_judge_model(),
        "scenario_id": loaded["scenario_id"],
        "termination_reason": sim.get("termination_reason"),
        "step_count": sim.get("step_count"),
        "tool_calls": trace.tool_names(),
        "all_passed": evaluated.get("all_passed", False),
        "outcome_results": evaluated["outcome_results"],
        "metrics": metrics_to_dict(compute_metrics([scenario_result])),
        "scenario_result": scenario_result,
        "messages": sim.get("messages", []),
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, default=str))
    print(json.dumps({
        "evaluation_kind": report["evaluation_kind"],
        "policy_only": report["policy_only"],
        "scenario_id": report["scenario_id"],
        "all_passed": report["all_passed"],
        "termination_reason": report["termination_reason"],
        "step_count": report["step_count"],
        "tool_calls": report["tool_calls"],
        "output": str(output),
    }, indent=2))
    raise SystemExit(0 if report["all_passed"] else 1)


if __name__ == "__main__":
    main()
