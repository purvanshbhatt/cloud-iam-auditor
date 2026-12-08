"""Tests for the offline AWS attack-path finder (`iam-audit paths`)."""

from __future__ import annotations

import json

import pytest
from clirunner import make_runner

from cloud_iam_auditor.attack_paths import (
    ADMIN,
    AttackPathError,
    find_paths,
    load_environment,
    to_mermaid,
)
from cloud_iam_auditor.main import app

A = "arn:aws:iam::111111111111"
B = "arn:aws:iam::222222222222"


@pytest.fixture()
def env(fixtures_dir):
    return load_environment(
        [fixtures_dir / "authz_account_a.json", fixtures_dir / "authz_account_b.json"]
    )


def _by_start(paths):
    return {p.start: p for p in paths}


def test_admins_detected(env):
    assert env.principals[f"{A}:user/ops-admin"].is_admin
    assert env.principals[f"{B}:role/BreakGlass"].is_admin
    assert not env.principals[f"{A}:user/intern"].is_admin


def test_cross_account_chain_from_ci_user(env):
    path = _by_start(find_paths(env))[f"{A}:user/dev-ci"]
    techniques = [s.technique for s in path.steps]
    assert techniques[0].startswith("Pass role lambda-deployer to lambda")
    assert techniques[1] == "Assume role OrgAuditRole (trust policy)"
    assert "AttachRolePolicy" in techniques[2]
    assert path.cross_account and path.steps[1].cross_account
    assert path.end == ADMIN
    assert path.steps[0].mitre.startswith("T1548.005")


def test_access_key_takeover(env):
    path = _by_start(find_paths(env))[f"{A}:user/intern"]
    assert len(path.steps) == 1
    assert path.steps[0].permissions == ["iam:CreateAccessKey"]
    assert path.end == f"{A}:user/ops-admin"
    assert not path.cross_account


def test_explicit_deny_blocks_path(env):
    assert f"{A}:user/auditor" not in _by_start(find_paths(env))


def test_start_filter_and_unknown_principal(env):
    paths = find_paths(env, [f"{A}:user/intern"])
    assert [p.start for p in paths] == [f"{A}:user/intern"]
    with pytest.raises(AttackPathError):
        find_paths(env, ["arn:aws:iam::999999999999:user/nobody"])


def test_cross_account_paths_sort_first(env):
    paths = find_paths(env)
    assert paths[0].cross_account


def test_max_hops_limits_search(env):
    paths = _by_start(find_paths(env, max_hops=2))
    assert f"{A}:user/dev-ci" not in paths
    assert f"{A}:user/intern" in paths


def test_mermaid_output(env):
    text = to_mermaid(find_paths(env), env)
    assert text.startswith("flowchart LR")
    assert "-.->" in text  # cross-account hop drawn dashed
    assert "ADMIN" in text


def _write(tmp_path, name, data):
    p = tmp_path / name
    p.write_text(json.dumps(data))
    return p


def _user(name, statements, groups=(), acct="333333333333"):
    return {
        "UserName": name,
        "Arn": f"arn:aws:iam::{acct}:user/{name}",
        "GroupList": list(groups),
        "AttachedManagedPolicies": [],
        "UserPolicyList": [
            {"PolicyName": "p", "PolicyDocument": {"Statement": statements}}
        ],
    }


def test_add_user_to_admin_group_and_conditional(tmp_path):
    data = {
        "UserDetailList": [
            _user(
                "joiner",
                [
                    {
                        "Effect": "Allow",
                        "Action": "iam:AddUserToGroup",
                        "Resource": "*",
                        "Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}},
                    }
                ],
            )
        ],
        "GroupDetailList": [
            {
                "GroupName": "admins",
                "Arn": "arn:aws:iam::333333333333:group/admins",
                "GroupPolicyList": [],
                "AttachedManagedPolicies": [
                    {"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
                ],
            }
        ],
        "RoleDetailList": [],
        "Policies": [],
    }
    env = load_environment([_write(tmp_path, "c.json", data)])
    (path,) = find_paths(env)
    assert "admin group admins" in path.steps[0].technique
    assert path.steps[0].conditional


def test_policy_version_and_trust_rewrite(tmp_path):
    acct = "444444444444"
    data = {
        "UserDetailList": [
            {
                "UserName": "versioner",
                "Arn": f"arn:aws:iam::{acct}:user/versioner",
                "GroupList": [],
                "AttachedManagedPolicies": [
                    {"PolicyArn": f"arn:aws:iam::{acct}:policy/mine"}
                ],
                "UserPolicyList": [],
            },
            _user(
                "rewriter",
                [
                    {
                        "Effect": "Allow",
                        "Action": ["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"],
                        "Resource": "*",
                    }
                ],
                acct=acct,
            ),
        ],
        "GroupDetailList": [],
        "RoleDetailList": [
            {
                "RoleName": "Locked",
                "Arn": f"arn:aws:iam::{acct}:role/Locked",
                "AssumeRolePolicyDocument": json.dumps(
                    {"Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                                    "Action": "sts:AssumeRole"}]}
                ),
                "AttachedManagedPolicies": [
                    {"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
                ],
                "RolePolicyList": [],
            }
        ],
        "Policies": [
            {
                "Arn": f"arn:aws:iam::{acct}:policy/mine",
                "PolicyVersionList": [
                    {
                        "IsDefaultVersion": True,
                        "Document": {
                            "Statement": [
                                {"Effect": "Allow", "Action": "iam:CreatePolicyVersion",
                                 "Resource": "*"}
                            ]
                        },
                    }
                ],
            }
        ],
    }
    env = load_environment([_write(tmp_path, "d.json", data)])
    paths = _by_start(find_paths(env))
    assert "new default version" in paths[f"arn:aws:iam::{acct}:user/versioner"].steps[0].technique
    rewrite = paths[f"arn:aws:iam::{acct}:user/rewriter"].steps[0]
    assert rewrite.technique.startswith("Rewrite trust policy of Locked")


def test_rejects_non_export(tmp_path):
    with pytest.raises(AttackPathError):
        load_environment([_write(tmp_path, "x.json", {"Statement": []})])
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(AttackPathError):
        load_environment([bad])


runner = make_runner()


def test_cli_json_and_exit_code(fixtures_dir):
    a = str(fixtures_dir / "authz_account_a.json")
    b = str(fixtures_dir / "authz_account_b.json")
    res = runner.invoke(app, ["paths", a, b, "--format", "json", "--exit-code"])
    assert res.exit_code == 1
    payload = json.loads(res.stdout)
    assert any(p["cross_account"] for p in payload)


def test_cli_table_mermaid_and_errors(fixtures_dir, tmp_path):
    a = str(fixtures_dir / "authz_account_a.json")
    b = str(fixtures_dir / "authz_account_b.json")
    res = runner.invoke(app, ["paths", a, b])
    assert res.exit_code == 0 and "cross-account" in res.stdout
    res = runner.invoke(app, ["paths", a, b, "-f", "mermaid"])
    assert res.stdout.startswith("flowchart LR")
    res = runner.invoke(app, ["paths", a, "--from", f"{A}:user/auditor"])
    assert "No path to admin" in res.stdout
    assert runner.invoke(app, ["paths", a, "-f", "xml"]).exit_code == 2
    assert runner.invoke(app, ["paths", a, "--from", "arn:nope"]).exit_code == 2


def test_more_techniques(tmp_path):
    acct = "555555555555"
    admin_role = {
        "RoleName": "AnyoneAdmin",
        "Arn": f"arn:aws:iam::{acct}:role/AnyoneAdmin",
        "AssumeRolePolicyDocument": {
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]
        },
        "AttachedManagedPolicies": [{"PolicyArn": "arn:aws:iam::aws:policy/IAMFullAccess"}],
        "RolePolicyList": [],
    }
    ec2_role = {
        "RoleName": "Ec2Admin",
        "Arn": f"arn:aws:iam::{acct}:role/Ec2Admin",
        "AssumeRolePolicyDocument": {
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                           "Action": "sts:AssumeRole"}]
        },
        "AttachedManagedPolicies": [
            {"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
        ],
        "RolePolicyList": [],
    }
    data = {
        "UserDetailList": [
            _user("wild", [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}], acct=acct),
            _user("launcher", [{"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"],
                                "Resource": "*"}], acct=acct),
            _user("selfie", [{"Effect": "Allow", "Action": "iam:PutUserPolicy",
                              "Resource": f"arn:aws:iam::{acct}:user/selfie"}], acct=acct),
            _user("grouper", [{"Effect": "Allow", "Action": "iam:AttachGroupPolicy",
                               "Resource": "*"}], groups=["devs"], acct=acct),
        ],
        "GroupDetailList": [
            {"GroupName": "devs", "Arn": f"arn:aws:iam::{acct}:group/devs",
             "GroupPolicyList": [], "AttachedManagedPolicies": []}
        ],
        "RoleDetailList": [admin_role, ec2_role],
        "Policies": [],
    }
    env = load_environment([_write(tmp_path, "e.json", data)])
    paths = _by_start(find_paths(env))
    u = f"arn:aws:iam::{acct}:user/"
    assert paths[u + "wild"].steps[0].technique.endswith("(wildcard trust)")
    assert "ec2" in paths[u + "launcher"].steps[0].technique
    assert "PutUserPolicy" in paths[u + "selfie"].steps[0].technique
    assert "my group" in paths[u + "grouper"].steps[0].technique


def test_policy_evaluation_edges(tmp_path):
    from urllib.parse import quote

    from cloud_iam_auditor.attack_paths import _parse_document

    stmts = _parse_document(
        quote(
            json.dumps(
                {
                    "Statement": [
                        {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
                        {"Effect": "Allow", "Action": "s3:*", "NotResource": "arn:aws:s3:::secret"},
                        {"Effect": "Allow", "Resource": "*"},
                    ]
                }
            )
        )
    )
    not_action, not_resource, empty = stmts
    assert not_action.covers("s3:GetObject", "*")
    assert not not_action.covers("iam:CreateUser", "*")
    assert not_resource.covers("s3:GetObject", "arn:aws:s3:::public")
    assert not not_resource.covers("s3:GetObject", "arn:aws:s3:::secret")
    assert not empty.covers("s3:GetObject", "*")


def test_deny_trust_and_group_paths(tmp_path):
    acct = "666666666666"
    data = {
        "UserDetailList": [
            _user(
                "joiner",
                [
                    {"Effect": "Allow", "Action": "iam:AddUserToGroup", "Resource": "*"},
                    {"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": "*"},
                    {"Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*"},
                    {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"},
                ],
                acct=acct,
            )
        ],
        "GroupDetailList": [
            {
                "GroupName": "inline-admins",
                "Arn": f"arn:aws:iam::{acct}:group/inline-admins",
                "GroupPolicyList": [
                    {"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}
                ],
                "AttachedManagedPolicies": [{"PolicyArn": f"arn:aws:iam::{acct}:policy/noversion"}],
            },
            {
                "GroupName": "elsewhere",
                "Arn": "arn:aws:iam::777777777777:group/elsewhere",
                "GroupPolicyList": [],
                "AttachedManagedPolicies": [],
            },
        ],
        "RoleDetailList": [
            {
                "RoleName": "DenyTrust",
                "Arn": f"arn:aws:iam::{acct}:role/DenyTrust",
                "AssumeRolePolicyDocument": {
                    "Statement": [
                        {"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"},
                        {"Effect": "Allow", "Principal": "*", "Action": "sts:TagSession"},
                        {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"},
                    ]
                },
                "AttachedManagedPolicies": [],
                "RolePolicyList": [],
            }
        ],
        "Policies": [
            {"Arn": f"arn:aws:iam::{acct}:policy/noversion", "PolicyVersionList": []}
        ],
    }
    env = load_environment([_write(tmp_path, "g.json", data)])
    (path,) = find_paths(env)
    assert "inline-admins" in path.steps[0].technique
