import json
import time
import uuid

import pytest
from botocore.exceptions import ClientError


def _name(prefix="fw"):
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def _code(exc):
    return exc.value.response["Error"]["Code"]


def _domain_list(r53r, domains=None):
    resp = r53r.create_firewall_domain_list(CreatorRequestId=_name("req"), Name=_name("dl"))
    dl = resp["FirewallDomainList"]
    if domains:
        r53r.update_firewall_domains(FirewallDomainListId=dl["Id"], Operation="ADD", Domains=domains)
    return dl


def _rule_group(r53r):
    return r53r.create_firewall_rule_group(CreatorRequestId=_name("req"), Name=_name("rg"))["FirewallRuleGroup"]


def _vpc(ec2):
    return ec2.create_vpc(CidrBlock="10.77.0.0/16")["Vpc"]["VpcId"]


# ---------------------------------------------------------------------------
# Domain lists
# ---------------------------------------------------------------------------

def test_domain_list_create_get_list_delete(route53resolver):
    r53r = route53resolver
    req = _name("req")
    name = _name("dl")
    dl = r53r.create_firewall_domain_list(
        CreatorRequestId=req, Name=name, Tags=[{"Key": "team", "Value": "sec"}])["FirewallDomainList"]
    assert dl["Id"].startswith("rslvr-fdl-")
    assert dl["Arn"].endswith(f":firewall-domain-list/{dl['Id']}")
    assert dl["Arn"].startswith("arn:aws:route53resolver:")
    assert dl["Name"] == name
    assert dl["CreatorRequestId"] == req
    assert dl["DomainCount"] == 0
    assert (dl["Status"], dl["StatusMessage"]) == ("COMPLETE", "Created Firewall Domain List")
    assert dl["CreationTime"] and dl["ModificationTime"]

    got = r53r.get_firewall_domain_list(FirewallDomainListId=dl["Id"])["FirewallDomainList"]
    assert got == dl
    listed = r53r.list_firewall_domain_lists()["FirewallDomainLists"]
    entry = next(d for d in listed if d["Id"] == dl["Id"])
    assert entry == {"Id": dl["Id"], "Arn": dl["Arn"], "Name": name, "CreatorRequestId": req}
    assert r53r.list_tags_for_resource(ResourceArn=dl["Arn"])["Tags"] == [{"Key": "team", "Value": "sec"}]

    deleted = r53r.delete_firewall_domain_list(FirewallDomainListId=dl["Id"])["FirewallDomainList"]
    assert deleted["Id"] == dl["Id"]
    assert (deleted["Status"], deleted["StatusMessage"]) == ("DELETING", "Deleting the Firewall Domain List")
    with pytest.raises(ClientError) as exc:
        r53r.get_firewall_domain_list(FirewallDomainListId=dl["Id"])
    assert _code(exc) == "ResourceNotFoundException"
    with pytest.raises(ClientError) as exc:
        r53r.delete_firewall_domain_list(FirewallDomainListId=dl["Id"])
    assert _code(exc) == "ResourceNotFoundException"


def test_update_and_list_firewall_domains(route53resolver):
    r53r = route53resolver
    dl = _domain_list(r53r)
    resp = r53r.update_firewall_domains(
        FirewallDomainListId=dl["Id"], Operation="ADD", Domains=["bad.example.com", "*.evil.example"])
    assert resp["Id"] == dl["Id"] and resp["Name"] == dl["Name"]
    assert sorted(r53r.list_firewall_domains(FirewallDomainListId=dl["Id"])["Domains"]) == [
        "*.evil.example.", "bad.example.com."]
    assert r53r.get_firewall_domain_list(FirewallDomainListId=dl["Id"])["FirewallDomainList"]["DomainCount"] == 2

    r53r.update_firewall_domains(FirewallDomainListId=dl["Id"], Operation="REMOVE", Domains=["bad.example.com"])
    assert r53r.list_firewall_domains(FirewallDomainListId=dl["Id"])["Domains"] == ["*.evil.example."]

    r53r.update_firewall_domains(FirewallDomainListId=dl["Id"], Operation="REPLACE", Domains=["a.example", "b.example"])
    assert sorted(r53r.list_firewall_domains(FirewallDomainListId=dl["Id"])["Domains"]) == ["a.example.", "b.example."]

    page = r53r.list_firewall_domains(FirewallDomainListId=dl["Id"], MaxResults=1)
    assert len(page["Domains"]) == 1 and page["NextToken"]
    rest = r53r.list_firewall_domains(FirewallDomainListId=dl["Id"], MaxResults=1, NextToken=page["NextToken"])
    assert sorted(page["Domains"] + rest["Domains"]) == ["a.example.", "b.example."]
    assert "NextToken" not in rest


def test_domains_are_normalised_and_sorted(route53resolver):
    r53r = route53resolver
    dl = _domain_list(r53r)
    r53r.update_firewall_domains(FirewallDomainListId=dl["Id"], Operation="ADD",
                                 Domains=["Bad.Example.com", "bad2.example.com.", "*.Wild.example.org"])
    assert r53r.list_firewall_domains(FirewallDomainListId=dl["Id"])["Domains"] == [
        "*.wild.example.org.", "bad.example.com.", "bad2.example.com."]
    r53r.update_firewall_domains(FirewallDomainListId=dl["Id"], Operation="ADD", Domains=["BAD.example.com"])
    r53r.update_firewall_domains(FirewallDomainListId=dl["Id"], Operation="REMOVE", Domains=["BAD.example.com"])
    assert r53r.list_firewall_domains(FirewallDomainListId=dl["Id"])["Domains"] == [
        "*.wild.example.org.", "bad2.example.com."]
    assert r53r.get_firewall_domain_list(FirewallDomainListId=dl["Id"])["FirewallDomainList"]["DomainCount"] == 2


def test_domain_list_status_follows_updates(route53resolver):
    r53r = route53resolver
    dl = _domain_list(r53r)
    # The answer to an update carries the status from before it; the list then reads UPDATING until the next read.
    first = r53r.update_firewall_domains(FirewallDomainListId=dl["Id"], Operation="ADD", Domains=["a.example"])
    assert (first["Status"], first["StatusMessage"]) == ("COMPLETE", "Created Firewall Domain List")
    second = r53r.update_firewall_domains(FirewallDomainListId=dl["Id"], Operation="REMOVE", Domains=["a.example"])
    assert (second["Status"], second["StatusMessage"]) == ("UPDATING", "Updating the Firewall Domain List")
    got = r53r.get_firewall_domain_list(FirewallDomainListId=dl["Id"])["FirewallDomainList"]
    assert (got["Status"], got["StatusMessage"]) == ("COMPLETE", "Finished domain list update")


def test_update_firewall_domains_unknown_list_and_bad_operation(route53resolver):
    r53r = route53resolver
    with pytest.raises(ClientError) as exc:
        r53r.update_firewall_domains(FirewallDomainListId="rslvr-fdl-0000000000000000", Operation="ADD", Domains=["a.example"])
    assert _code(exc) == "ResourceNotFoundException"
    dl = _domain_list(r53r)
    with pytest.raises(ClientError) as exc:
        r53r.update_firewall_domains(FirewallDomainListId=dl["Id"], Operation="DENY", Domains=["a.example"])
    assert _code(exc) == "ValidationException"


# ---------------------------------------------------------------------------
# Rule groups and rules
# ---------------------------------------------------------------------------

def test_rule_group_create_get_list_delete(route53resolver):
    r53r = route53resolver
    req = _name("req")
    name = _name("rg")
    rg = r53r.create_firewall_rule_group(
        CreatorRequestId=req, Name=name, Tags=[{"Key": "k", "Value": "v"}])["FirewallRuleGroup"]
    assert rg["Id"].startswith("rslvr-frg-")
    assert rg["Arn"].endswith(f":firewall-rule-group/{rg['Id']}")
    assert rg["Name"] == name and rg["CreatorRequestId"] == req
    assert rg["RuleCount"] == 0 and rg["Status"] == "COMPLETE" and rg["ShareStatus"] == "NOT_SHARED"
    assert rg["OwnerId"] == rg["Arn"].split(":")[4]
    assert rg["StatusMessage"] == "Created Firewall Rule Group"

    assert r53r.get_firewall_rule_group(FirewallRuleGroupId=rg["Id"])["FirewallRuleGroup"] == rg
    entry = next(g for g in r53r.list_firewall_rule_groups()["FirewallRuleGroups"] if g["Id"] == rg["Id"])
    assert entry == {"Id": rg["Id"], "Arn": rg["Arn"], "Name": name, "OwnerId": rg["OwnerId"],
                     "CreatorRequestId": req, "ShareStatus": "NOT_SHARED"}
    assert r53r.list_tags_for_resource(ResourceArn=rg["Arn"])["Tags"] == [{"Key": "k", "Value": "v"}]

    r53r.delete_firewall_rule_group(FirewallRuleGroupId=rg["Id"])
    with pytest.raises(ClientError) as exc:
        r53r.get_firewall_rule_group(FirewallRuleGroupId=rg["Id"])
    assert _code(exc) == "ResourceNotFoundException"


def test_rule_create_update_list_delete(route53resolver):
    r53r = route53resolver
    rg = _rule_group(r53r)
    block_list = _domain_list(r53r, ["bad.example.com"])
    allow_list = _domain_list(r53r, ["good.example.com"])

    block = r53r.create_firewall_rule(
        CreatorRequestId=_name("req"), FirewallRuleGroupId=rg["Id"], FirewallDomainListId=block_list["Id"],
        Priority=100, Action="BLOCK", BlockResponse="NXDOMAIN", Name="block-bad")["FirewallRule"]
    assert block["FirewallRuleGroupId"] == rg["Id"]
    assert block["FirewallDomainListId"] == block_list["Id"]
    assert (block["Priority"], block["Action"], block["BlockResponse"], block["Name"]) == (
        100, "BLOCK", "NXDOMAIN", "block-bad")
    assert block["CreationTime"] and block["ModificationTime"]
    allow = r53r.create_firewall_rule(
        CreatorRequestId=_name("req"), FirewallRuleGroupId=rg["Id"], FirewallDomainListId=allow_list["Id"],
        Priority=200, Action="ALLOW", Name="allow-good")["FirewallRule"]
    assert "BlockResponse" not in allow

    assert r53r.get_firewall_rule_group(FirewallRuleGroupId=rg["Id"])["FirewallRuleGroup"]["RuleCount"] == 2
    rules = r53r.list_firewall_rules(FirewallRuleGroupId=rg["Id"])["FirewallRules"]
    assert [r["Priority"] for r in rules] == [100, 200]
    assert [r["Name"] for r in r53r.list_firewall_rules(FirewallRuleGroupId=rg["Id"], Action="ALLOW")["FirewallRules"]] == [
        "allow-good"]
    assert [r["Name"] for r in r53r.list_firewall_rules(FirewallRuleGroupId=rg["Id"], Priority=100)["FirewallRules"]] == [
        "block-bad"]

    updated = r53r.update_firewall_rule(
        FirewallRuleGroupId=rg["Id"], FirewallDomainListId=block_list["Id"], Priority=150, Action="BLOCK",
        BlockResponse="OVERRIDE", BlockOverrideDomain="sinkhole.example.com", BlockOverrideDnsType="CNAME",
        BlockOverrideTtl=60)["FirewallRule"]
    assert (updated["Priority"], updated["BlockResponse"], updated["BlockOverrideDomain"],
            updated["BlockOverrideDnsType"], updated["BlockOverrideTtl"]) == (
        150, "OVERRIDE", "sinkhole.example.com", "CNAME", 60)
    assert updated["Name"] == "block-bad"

    deleted = r53r.delete_firewall_rule(FirewallRuleGroupId=rg["Id"], FirewallDomainListId=allow_list["Id"])["FirewallRule"]
    assert deleted["FirewallDomainListId"] == allow_list["Id"]
    assert r53r.get_firewall_rule_group(FirewallRuleGroupId=rg["Id"])["FirewallRuleGroup"]["RuleCount"] == 1
    with pytest.raises(ClientError) as exc:
        r53r.delete_firewall_rule(FirewallRuleGroupId=rg["Id"], FirewallDomainListId=allow_list["Id"])
    assert _code(exc) == "ResourceNotFoundException"


def test_rule_validation(route53resolver):
    r53r = route53resolver
    rg = _rule_group(r53r)
    dl = _domain_list(r53r)
    other = _domain_list(r53r)
    base = dict(CreatorRequestId=_name("req"), FirewallRuleGroupId=rg["Id"], FirewallDomainListId=dl["Id"],
                Priority=100, Name="r")
    with pytest.raises(ClientError) as exc:  # BLOCK needs a BlockResponse
        r53r.create_firewall_rule(Action="BLOCK", **base)
    assert _code(exc) == "ValidationException"
    with pytest.raises(ClientError) as exc:  # OVERRIDE needs the three BlockOverride settings
        r53r.create_firewall_rule(Action="BLOCK", BlockResponse="OVERRIDE", **base)
    assert _code(exc) == "ValidationException"
    with pytest.raises(ClientError) as exc:  # unknown domain list
        r53r.create_firewall_rule(Action="ALLOW", **{**base, "FirewallDomainListId": "rslvr-fdl-0000000000000000"})
    assert _code(exc) == "ResourceNotFoundException"
    with pytest.raises(ClientError) as exc:  # unknown rule group
        r53r.create_firewall_rule(Action="ALLOW", **{**base, "FirewallRuleGroupId": "rslvr-frg-0000000000000000"})
    assert _code(exc) == "ResourceNotFoundException"
    r53r.create_firewall_rule(Action="ALLOW", **base)
    with pytest.raises(ClientError) as exc:  # a priority is unique within the group
        r53r.create_firewall_rule(Action="ALLOW", **{**base, "FirewallDomainListId": other["Id"]})
    assert _code(exc) == "ValidationException"
    assert "[RSLVR-02203]" in exc.value.response["Error"]["Message"]


def test_rule_changes_leave_the_group_updating_until_read(route53resolver):
    r53r = route53resolver
    rg = _rule_group(r53r)
    dl = _domain_list(r53r)
    r53r.create_firewall_rule(CreatorRequestId=_name("req"), FirewallRuleGroupId=rg["Id"],
                              FirewallDomainListId=dl["Id"], Priority=10, Action="ALLOW", Name="r")
    got = r53r.get_firewall_rule_group(FirewallRuleGroupId=rg["Id"])["FirewallRuleGroup"]
    assert (got["Status"], got["StatusMessage"], got["RuleCount"]) == ("COMPLETE", "Finished rule group update", 1)


def test_rule_validation_messages(route53resolver):
    r53r = route53resolver
    rg = _rule_group(r53r)
    dl = _domain_list(r53r)
    base = dict(CreatorRequestId=_name("req"), FirewallRuleGroupId=rg["Id"], FirewallDomainListId=dl["Id"],
                Priority=100, Name="r")

    def refused(code, **kw):
        with pytest.raises(ClientError) as exc:
            r53r.create_firewall_rule(**{**base, **kw})
        assert _code(exc) == "ValidationException"
        assert exc.value.response["Error"]["Message"].startswith(f"[{code}]")

    refused("RSLVR-02010", Action="ALLOW", BlockResponse="NODATA")
    refused("RSLVR-02010", Action="ALERT", BlockResponse="NXDOMAIN")
    refused("RSLVR-02016", Action="BLOCK")
    refused("RSLVR-02014", Action="BLOCK", BlockResponse="OVERRIDE")
    refused("RSLVR-02012", Action="BLOCK", BlockResponse="NODATA", BlockOverrideDomain="x.example.com")
    refused("RSLVR-02012", Action="BLOCK", BlockResponse="NXDOMAIN", BlockOverrideDnsType="CNAME")


def test_delete_domain_list_in_use_by_a_rule(route53resolver):
    r53r = route53resolver
    rg = _rule_group(r53r)
    dl = _domain_list(r53r)
    r53r.create_firewall_rule(CreatorRequestId=_name("req"), FirewallRuleGroupId=rg["Id"],
                              FirewallDomainListId=dl["Id"], Priority=10, Action="ALLOW", Name="r")
    with pytest.raises(ClientError) as exc:
        r53r.delete_firewall_domain_list(FirewallDomainListId=dl["Id"])
    assert _code(exc) == "ConflictException"
    assert exc.value.response["Error"]["Message"] == (
        "[RSLVR-02304] The DNS Firewall domain list is associated with a DNS Firewall rule : "
        f'"{rg["Id"]}". Delete the rule and then try again.')
    r53r.delete_firewall_rule(FirewallRuleGroupId=rg["Id"], FirewallDomainListId=dl["Id"])
    r53r.delete_firewall_domain_list(FirewallDomainListId=dl["Id"])


def test_rule_without_domain_list_is_not_supported(route53resolver):
    r53r = route53resolver
    rg = _rule_group(r53r)
    with pytest.raises(ClientError) as exc:  # DnsThreatProtection is the model's alternative: not supported
        r53r.create_firewall_rule(CreatorRequestId=_name("req"), FirewallRuleGroupId=rg["Id"], Priority=10,
                                  Action="BLOCK", BlockResponse="NODATA", Name="r",
                                  DnsThreatProtection="DNS_TUNNELING", ConfidenceThreshold="HIGH")
    assert _code(exc) == "ValidationException"


def test_two_rules_cannot_share_a_domain_list(route53resolver):
    r53r = route53resolver
    rg = _rule_group(r53r)
    dl = _domain_list(r53r)
    r53r.create_firewall_rule(CreatorRequestId=_name("req"), FirewallRuleGroupId=rg["Id"],
                              FirewallDomainListId=dl["Id"], Priority=10, Action="ALLOW", Name=_name("r"))
    with pytest.raises(ClientError) as exc:
        r53r.create_firewall_rule(CreatorRequestId=_name("req"), FirewallRuleGroupId=rg["Id"],
                                  FirewallDomainListId=dl["Id"], Priority=20, Action="ALLOW", Name=_name("r"))
    assert _code(exc) == "ValidationException"
    assert exc.value.response["Error"]["Message"] == (
        f"[RSLVR-02202] You can\u2019t associate a rule with this DNS Firewall rule group \"{rg['Id']}\". "
        f'It already has a rule associated with the domain list "{dl["Id"]}".')


# ---------------------------------------------------------------------------
# Associations
# ---------------------------------------------------------------------------

def test_association_lifecycle(route53resolver, ec2):
    r53r = route53resolver
    rg = _rule_group(r53r)
    vpc = _vpc(ec2)
    req = _name("req")
    assoc = r53r.associate_firewall_rule_group(
        CreatorRequestId=req, FirewallRuleGroupId=rg["Id"], VpcId=vpc, Priority=101, Name="assoc",
        Tags=[{"Key": "k", "Value": "v"}])["FirewallRuleGroupAssociation"]
    assert assoc["Id"].startswith("rslvr-frgassoc-")
    assert assoc["Arn"].endswith(f":firewall-rule-group-association/{assoc['Id']}")
    assert (assoc["FirewallRuleGroupId"], assoc["VpcId"], assoc["Priority"], assoc["Name"]) == (rg["Id"], vpc, 101, "assoc")
    assert assoc["MutationProtection"] == "DISABLED"
    assert assoc["CreatorRequestId"] == req
    # Create answers as the AssociateFirewallRuleGroup API reference sample does; the next read shows COMPLETE.
    assert (assoc["Status"], assoc["StatusMessage"]) == ("UPDATING", "Creating Firewall Rule Group Association")

    got = r53r.get_firewall_rule_group_association(FirewallRuleGroupAssociationId=assoc["Id"])["FirewallRuleGroupAssociation"]
    assert got["Id"] == assoc["Id"]
    assert (got["Status"], got["StatusMessage"]) == ("COMPLETE", "Finished rule group association update")
    assert r53r.list_tags_for_resource(ResourceArn=assoc["Arn"])["Tags"] == [{"Key": "k", "Value": "v"}]
    by_vpc = r53r.list_firewall_rule_group_associations(VpcId=vpc)["FirewallRuleGroupAssociations"]
    assert [a["Id"] for a in by_vpc] == [assoc["Id"]]
    by_group = r53r.list_firewall_rule_group_associations(FirewallRuleGroupId=rg["Id"])["FirewallRuleGroupAssociations"]
    assert [a["Id"] for a in by_group] == [assoc["Id"]]

    updated = r53r.update_firewall_rule_group_association(
        FirewallRuleGroupAssociationId=assoc["Id"], Priority=300, Name="renamed",
        MutationProtection="ENABLED")["FirewallRuleGroupAssociation"]
    assert (updated["Priority"], updated["Name"], updated["MutationProtection"]) == (300, "renamed", "ENABLED")

    with pytest.raises(ClientError) as exc:  # mutation protection forbids removal and change
        r53r.disassociate_firewall_rule_group(FirewallRuleGroupAssociationId=assoc["Id"])
    assert _code(exc) == "ValidationException"
    assert exc.value.response["Error"]["Message"] == (
        "[RSLVR-02307] The DNS Firewall rule group association is under mutation protection. "
        "Remove the mutation protection and try again.")
    with pytest.raises(ClientError) as exc:
        r53r.update_firewall_rule_group_association(FirewallRuleGroupAssociationId=assoc["Id"], Priority=400)
    assert _code(exc) == "ValidationException" and "[RSLVR-02307]" in exc.value.response["Error"]["Message"]
    r53r.update_firewall_rule_group_association(FirewallRuleGroupAssociationId=assoc["Id"], MutationProtection="DISABLED")

    with pytest.raises(ClientError) as exc:  # a rule group in use by a VPC cannot be deleted
        r53r.delete_firewall_rule_group(FirewallRuleGroupId=rg["Id"])
    assert _code(exc) == "ConflictException"

    gone = r53r.disassociate_firewall_rule_group(FirewallRuleGroupAssociationId=assoc["Id"])[
        "FirewallRuleGroupAssociation"]
    assert (gone["Status"], gone["StatusMessage"]) == ("DELETING", "Deleting the Firewall Rule Group Association")
    with pytest.raises(ClientError) as exc:
        r53r.get_firewall_rule_group_association(FirewallRuleGroupAssociationId=assoc["Id"])
    assert _code(exc) == "ResourceNotFoundException"
    r53r.delete_firewall_rule_group(FirewallRuleGroupId=rg["Id"])


def test_association_validation(route53resolver, ec2):
    r53r = route53resolver
    rg = _rule_group(r53r)
    vpc = _vpc(ec2)
    base = dict(CreatorRequestId=_name("req"), FirewallRuleGroupId=rg["Id"], VpcId=vpc, Priority=101, Name="a")
    with pytest.raises(ClientError) as exc:
        r53r.associate_firewall_rule_group(**{**base, "VpcId": "vpc-0000000000000000"})
    assert _code(exc) == "ResourceNotFoundException"
    with pytest.raises(ClientError) as exc:
        r53r.associate_firewall_rule_group(**{**base, "FirewallRuleGroupId": "rslvr-frg-0000000000000000"})
    assert _code(exc) == "ResourceNotFoundException"
    for bad in (100, 9900):  # the allowed priorities exclude 100 and 9900
        with pytest.raises(ClientError) as exc:
            r53r.associate_firewall_rule_group(**{**base, "Priority": bad})
        assert _code(exc) == "ValidationException"
        assert exc.value.response["Error"]["Message"] == (
            '[RSLVR-02017] The priority value you provided is reserved. Provide a number between "100" and "9900".')
    first = r53r.associate_firewall_rule_group(**base)["FirewallRuleGroupAssociation"]
    other = _rule_group(r53r)
    with pytest.raises(ClientError) as exc:  # one priority per VPC
        r53r.associate_firewall_rule_group(**{**base, "FirewallRuleGroupId": other["Id"]})
    assert _code(exc) == "ValidationException"
    assert exc.value.response["Error"]["Message"] == (
        f'[RSLVR-02303] This priority is the same with another association: "{first["Id"]}" . '
        "Try again with another priority number.")


def test_rule_group_cannot_be_associated_to_the_same_vpc_twice(route53resolver, ec2):
    r53r = route53resolver
    rg = _rule_group(r53r)
    vpc = _vpc(ec2)
    base = dict(CreatorRequestId=_name("req"), FirewallRuleGroupId=rg["Id"], VpcId=vpc, Priority=101, Name="a")
    r53r.associate_firewall_rule_group(**base)
    for priority in (101, 102):
        with pytest.raises(ClientError) as exc:
            r53r.associate_firewall_rule_group(**{**base, "Priority": priority})
        assert _code(exc) == "ValidationException"
        assert exc.value.response["Error"]["Message"] == (
            f'[RSLVR-02302] This DNS Firewall rule group can\u2019t be associated to a VPC: "{vpc}". '
            f'It is already associated to VPC "{rg["Id"]}". '
            "Try again with another VPC or DNS Firewall rule group.")
    assert len(r53r.list_firewall_rule_group_associations(FirewallRuleGroupId=rg["Id"])
               ["FirewallRuleGroupAssociations"]) == 1


def test_delete_rule_group_while_associated(route53resolver, ec2):
    r53r = route53resolver
    rg = _rule_group(r53r)
    r53r.associate_firewall_rule_group(CreatorRequestId=_name("req"), FirewallRuleGroupId=rg["Id"],
                                       VpcId=_vpc(ec2), Priority=101, Name="a")
    with pytest.raises(ClientError) as exc:
        r53r.delete_firewall_rule_group(FirewallRuleGroupId=rg["Id"])
    assert _code(exc) == "ConflictException"
    assert exc.value.response["Error"]["Message"].startswith("[RSLVR-02101]")
    dl = _domain_list(r53r)
    r53r.create_firewall_rule(CreatorRequestId=_name("req"), FirewallRuleGroupId=rg["Id"],
                              FirewallDomainListId=dl["Id"], Priority=10, Action="ALLOW", Name="r")
    with pytest.raises(ClientError) as exc:  # the rule takes precedence
        r53r.delete_firewall_rule_group(FirewallRuleGroupId=rg["Id"])
    assert exc.value.response["Error"]["Message"].startswith("[RSLVR-02103]")


def test_tag_untag(route53resolver):
    r53r = route53resolver
    dl = _domain_list(r53r)
    r53r.tag_resource(ResourceArn=dl["Arn"], Tags=[{"Key": "a", "Value": "1"}, {"Key": "b", "Value": "2"}])
    r53r.untag_resource(ResourceArn=dl["Arn"], TagKeys=["a"])
    assert r53r.list_tags_for_resource(ResourceArn=dl["Arn"])["Tags"] == [{"Key": "b", "Value": "2"}]
    with pytest.raises(ClientError) as exc:
        r53r.tag_resource(ResourceArn=dl["Arn"].replace(dl["Id"], "rslvr-fdl-0000000000000000"),
                          Tags=[{"Key": "a", "Value": "1"}])
    assert _code(exc) == "ResourceNotFoundException"


# ---------------------------------------------------------------------------
# Firewall config
# ---------------------------------------------------------------------------

def _config_client(access_key="test", region="us-east-1"):
    import boto3
    from botocore.config import Config
    from conftest import ENDPOINT
    return boto3.client("route53resolver", endpoint_url=ENDPOINT, aws_access_key_id=access_key,
                        aws_secret_access_key="test", region_name=region,
                        config=Config(region_name=region, retries={"max_attempts": 0}))


def test_get_firewall_config_defaults_to_fail_closed(route53resolver, ec2):
    r53r = route53resolver
    vpc = _vpc(ec2)
    config = r53r.get_firewall_config(ResourceId=vpc)["FirewallConfig"]
    assert config["ResourceId"] == vpc
    assert config["FirewallFailOpen"] == "DISABLED"
    assert config["Id"].startswith("rslvr-fc-")
    assert config["OwnerId"] == "000000000000"
    # The config is created once: its id does not change between reads.
    assert r53r.get_firewall_config(ResourceId=vpc)["FirewallConfig"] == config


def test_update_firewall_config(route53resolver, ec2):
    r53r = route53resolver
    vpc = _vpc(ec2)
    default = r53r.get_firewall_config(ResourceId=vpc)["FirewallConfig"]
    for value in ("ENABLED", "USE_LOCAL_RESOURCE_SETTING", "DISABLED"):
        config = r53r.update_firewall_config(ResourceId=vpc, FirewallFailOpen=value)["FirewallConfig"]
        assert (config["Id"], config["ResourceId"], config["OwnerId"]) == (
            default["Id"], vpc, default["OwnerId"])
        assert config["FirewallFailOpen"] == value
        assert r53r.get_firewall_config(ResourceId=vpc)["FirewallConfig"] == config


def test_update_firewall_config_creates_the_config(route53resolver, ec2):
    r53r = route53resolver
    vpc = _vpc(ec2)
    config = r53r.update_firewall_config(ResourceId=vpc, FirewallFailOpen="DISABLED")["FirewallConfig"]
    assert config["Id"].startswith("rslvr-fc-") and config["FirewallFailOpen"] == "DISABLED"
    assert r53r.get_firewall_config(ResourceId=vpc)["FirewallConfig"] == config


def test_firewall_config_validation(route53resolver, ec2):
    r53r = route53resolver
    vpc = _vpc(ec2)
    with pytest.raises(ClientError) as exc:
        r53r.update_firewall_config(ResourceId=vpc, FirewallFailOpen="MAYBE")
    assert _code(exc) == "ValidationException"
    assert "FirewallFailOpen" in exc.value.response["Error"]["Message"]
    for call in (lambda: r53r.get_firewall_config(ResourceId="vpc-0123456789abcdef0"),
                 lambda: r53r.update_firewall_config(ResourceId="vpc-0123456789abcdef0",
                                                     FirewallFailOpen="DISABLED")):
        with pytest.raises(ClientError) as exc:
            call()
        assert _code(exc) == "ResourceNotFoundException"
        assert exc.value.response["Error"]["Message"] == "Can't find the resource with ID 'vpc-0123456789abcdef0'"


def test_list_firewall_configs(route53resolver, ec2):
    r53r = route53resolver
    vpcs = [_vpc(ec2) for _ in range(2)]
    r53r.update_firewall_config(ResourceId=vpcs[0], FirewallFailOpen="ENABLED")
    configs = {c["ResourceId"]: c for c in r53r.list_firewall_configs()["FirewallConfigs"]}
    assert configs[vpcs[0]]["FirewallFailOpen"] == "ENABLED"
    assert configs[vpcs[1]]["FirewallFailOpen"] == "DISABLED"  # a VPC without a stored config reads as the default
    assert configs[vpcs[1]] == r53r.get_firewall_config(ResourceId=vpcs[1])["FirewallConfig"]


def test_list_firewall_configs_pages(route53resolver, ec2):
    r53r = route53resolver
    for _ in range(6):
        _vpc(ec2)
    seen, token = [], None
    while True:
        kw = {"MaxResults": 5, **({"NextToken": token} if token else {})}
        page = r53r.list_firewall_configs(**kw)
        assert len(page["FirewallConfigs"]) <= 5
        seen += [c["Id"] for c in page["FirewallConfigs"]]
        token = page.get("NextToken")
        if not token:
            break
    assert len(seen) == len(set(seen)) >= 6


def test_list_firewall_configs_max_results_range():
    """The model's range is 5 to 10; botocore checks it client side, so send the request unsigned."""
    import urllib.error
    import urllib.request
    from conftest import ENDPOINT
    for bad in (4, 11):
        req = urllib.request.Request(
            ENDPOINT, data=json.dumps({"MaxResults": bad}).encode(),
            headers={"X-Amz-Target": "Route53Resolver.ListFirewallConfigs",
                     "Content-Type": "application/x-amz-json-1.1"})
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req)
        body = json.loads(exc.value.read())
        assert (exc.value.code, body["__type"]) == (400, "ValidationException")


def test_firewall_config_is_scoped_to_account_and_region(route53resolver, ec2):
    r53r = route53resolver
    vpc = _vpc(ec2)
    r53r.update_firewall_config(ResourceId=vpc, FirewallFailOpen="ENABLED")
    for other in (_config_client(access_key="111111111111"), _config_client(region="us-west-2")):
        with pytest.raises(ClientError) as exc:  # the VPC does not exist there
            other.get_firewall_config(ResourceId=vpc)
        assert _code(exc) == "ResourceNotFoundException"
        assert vpc not in [c["ResourceId"] for c in other.list_firewall_configs()["FirewallConfigs"]]


def test_firewall_config_goes_with_its_vpc(route53resolver, ec2):
    r53r = route53resolver
    vpc = _vpc(ec2)
    r53r.update_firewall_config(ResourceId=vpc, FirewallFailOpen="ENABLED")
    ec2.delete_vpc(VpcId=vpc)
    assert vpc not in [c["ResourceId"] for c in r53r.list_firewall_configs()["FirewallConfigs"]]
    with pytest.raises(ClientError) as exc:
        r53r.get_firewall_config(ResourceId=vpc)
    assert _code(exc) == "ResourceNotFoundException"


# ---------------------------------------------------------------------------
# CloudFormation
# ---------------------------------------------------------------------------

def _wait(cfn, name, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
        if not stack["StackStatus"].endswith("IN_PROGRESS"):
            return stack
        time.sleep(0.3)
    raise AssertionError(f"{name} still in progress")


def _fw_template(domains=("bad.example.com",), priority=101):
    return json.dumps({"Resources": {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.88.0.0/16"}},
        "Bad": {"Type": "AWS::Route53Resolver::FirewallDomainList", "Properties": {
            "Name": "bad", "Domains": list(domains), "Tags": [{"Key": "k", "Value": "v"}]}},
        "Good": {"Type": "AWS::Route53Resolver::FirewallDomainList", "Properties": {
            "Name": "good", "Domains": ["good.example.com"]}},
        "Group": {"Type": "AWS::Route53Resolver::FirewallRuleGroup", "Properties": {
            "Name": "group", "FirewallRules": [
                {"Action": "BLOCK", "BlockResponse": "NXDOMAIN", "FirewallDomainListId": {"Ref": "Bad"},
                 "Priority": 100},
                {"Action": "ALLOW", "FirewallDomainListId": {"Ref": "Good"}, "Priority": 200}]}},
        "Assoc": {"Type": "AWS::Route53Resolver::FirewallRuleGroupAssociation", "Properties": {
            "FirewallRuleGroupId": {"Ref": "Group"}, "VpcId": {"Ref": "Vpc"}, "Priority": priority,
            "Name": "assoc", "MutationProtection": "DISABLED"}}},
        "Outputs": {
            "BadId": {"Value": {"Ref": "Bad"}}, "BadArn": {"Value": {"Fn::GetAtt": ["Bad", "Arn"]}},
            "BadCount": {"Value": {"Fn::GetAtt": ["Bad", "DomainCount"]}},
            "BadStatus": {"Value": {"Fn::GetAtt": ["Bad", "Status"]}},
            "BadMessage": {"Value": {"Fn::GetAtt": ["Bad", "StatusMessage"]}},
            "GroupMessage": {"Value": {"Fn::GetAtt": ["Group", "StatusMessage"]}},
            "AssocMessage": {"Value": {"Fn::GetAtt": ["Assoc", "StatusMessage"]}},
            "GroupId": {"Value": {"Ref": "Group"}}, "GroupArn": {"Value": {"Fn::GetAtt": ["Group", "Arn"]}},
            "GroupRules": {"Value": {"Fn::GetAtt": ["Group", "RuleCount"]}},
            "GroupOwner": {"Value": {"Fn::GetAtt": ["Group", "OwnerId"]}},
            "AssocId": {"Value": {"Ref": "Assoc"}}, "AssocArn": {"Value": {"Fn::GetAtt": ["Assoc", "Arn"]}},
            "AssocStatus": {"Value": {"Fn::GetAtt": ["Assoc", "Status"]}},
            "VpcId": {"Value": {"Ref": "Vpc"}}}})


def test_cfn_dns_firewall_stack(cfn, route53resolver):
    r53r = route53resolver
    name = f"fw-{uuid.uuid4().hex[:8]}"
    cfn.create_stack(StackName=name, TemplateBody=_fw_template())
    stack = _wait(cfn, name)
    assert stack["StackStatus"] == "CREATE_COMPLETE", stack.get("StackStatusReason")
    out = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}

    assert out["BadId"].startswith("rslvr-fdl-") and out["BadArn"].endswith(out["BadId"])
    assert out["BadCount"] == "1" and out["BadStatus"] == "COMPLETE"
    assert out["BadMessage"] == "Finished domain list update"
    assert out["GroupMessage"] == "Finished rule group update"
    assert out["AssocMessage"] == "Finished rule group association update"
    assert r53r.list_firewall_domains(FirewallDomainListId=out["BadId"])["Domains"] == ["bad.example.com."]
    tags = {t["Key"]: t["Value"] for t in r53r.list_tags_for_resource(ResourceArn=out["BadArn"])["Tags"]}
    assert tags["k"] == "v"

    assert out["GroupId"].startswith("rslvr-frg-") and out["GroupArn"].endswith(out["GroupId"])
    assert out["GroupRules"] == "2"
    rg = r53r.get_firewall_rule_group(FirewallRuleGroupId=out["GroupId"])["FirewallRuleGroup"]
    assert rg["OwnerId"] == out["GroupOwner"] and rg["RuleCount"] == 2
    rules = r53r.list_firewall_rules(FirewallRuleGroupId=out["GroupId"])["FirewallRules"]
    assert [(r["Priority"], r["Action"], r.get("BlockResponse")) for r in rules] == [
        (100, "BLOCK", "NXDOMAIN"), (200, "ALLOW", None)]
    assert rules[0]["FirewallDomainListId"] == out["BadId"]

    assert out["AssocId"].startswith("rslvr-frgassoc-") and out["AssocArn"].endswith(out["AssocId"])
    assert out["AssocStatus"] == "COMPLETE"
    assoc = r53r.get_firewall_rule_group_association(FirewallRuleGroupAssociationId=out["AssocId"])[
        "FirewallRuleGroupAssociation"]
    assert (assoc["FirewallRuleGroupId"], assoc["VpcId"], assoc["Priority"], assoc["Name"]) == (
        out["GroupId"], out["VpcId"], 101, "assoc")

    # In-place update: domains, priority.
    cfn.update_stack(StackName=name, TemplateBody=_fw_template(domains=("bad.example.com", "worse.example.com"),
                                                                priority=150))
    stack = _wait(cfn, name)
    assert stack["StackStatus"] == "UPDATE_COMPLETE", stack.get("StackStatusReason")
    assert sorted(r53r.list_firewall_domains(FirewallDomainListId=out["BadId"])["Domains"]) == [
        "bad.example.com.", "worse.example.com."]
    assert r53r.get_firewall_rule_group_association(FirewallRuleGroupAssociationId=out["AssocId"])[
        "FirewallRuleGroupAssociation"]["Priority"] == 150

    cfn.delete_stack(StackName=name)
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            if cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"] == "DELETE_FAILED":
                break
        except ClientError:
            break
        time.sleep(0.3)
    for call, kw in ((r53r.get_firewall_domain_list, {"FirewallDomainListId": out["BadId"]}),
                     (r53r.get_firewall_rule_group, {"FirewallRuleGroupId": out["GroupId"]}),
                     (r53r.get_firewall_rule_group_association,
                      {"FirewallRuleGroupAssociationId": out["AssocId"]})):
        with pytest.raises(ClientError) as exc:
            call(**kw)
        assert _code(exc) == "ResourceNotFoundException"


def _stack_status(cfn, name, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            status = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
        except ClientError:
            return "GONE"
        if not status.endswith("IN_PROGRESS"):
            return status
        time.sleep(0.3)
    raise AssertionError(f"{name} still in progress")


def test_cfn_delete_fails_while_mutation_protection_is_enabled(cfn, route53resolver):
    r53r = route53resolver
    name = f"fwmp-{uuid.uuid4().hex[:8]}"
    template = json.loads(_fw_template())
    template["Resources"]["Assoc"]["Properties"]["MutationProtection"] = "ENABLED"
    cfn.create_stack(StackName=name, TemplateBody=json.dumps(template))
    stack = _wait(cfn, name)
    assert stack["StackStatus"] == "CREATE_COMPLETE", stack.get("StackStatusReason")
    out = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}

    cfn.delete_stack(StackName=name)
    assert _stack_status(cfn, name) == "DELETE_FAILED"
    events = cfn.describe_stack_events(StackName=name)["StackEvents"]
    reason = next(e["ResourceStatusReason"] for e in events
                  if e["LogicalResourceId"] == "Assoc" and e["ResourceStatus"] == "DELETE_FAILED")
    assert reason.startswith('Resource handler returned message: "Invalid request provided: '
                             f'DisassociateFirewallRuleGroupRequest(FirewallRuleGroupAssociationId={out["AssocId"]})" '
                             "(RequestToken: ")
    assert reason.endswith(", HandlerErrorCode: InvalidRequest)")
    # AWS lists only [Assoc]: it skips what depends on it; Ministack's generic stack delete retries those too.
    assert cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatusReason"].startswith(
        "The following resource(s) failed to delete: [Assoc")
    assert r53r.get_firewall_rule_group_association(FirewallRuleGroupAssociationId=out["AssocId"])
    assert r53r.get_firewall_rule_group(FirewallRuleGroupId=out["GroupId"])

    r53r.update_firewall_rule_group_association(FirewallRuleGroupAssociationId=out["AssocId"],
                                                MutationProtection="DISABLED")
    cfn.delete_stack(StackName=name)
    assert _stack_status(cfn, name) == "GONE"
    with pytest.raises(ClientError) as exc:
        r53r.get_firewall_rule_group(FirewallRuleGroupId=out["GroupId"])
    assert _code(exc) == "ResourceNotFoundException"


def test_cfn_delete_succeeds_when_resources_are_already_gone(cfn, route53resolver):
    r53r = route53resolver
    name = f"fwgone-{uuid.uuid4().hex[:8]}"
    cfn.create_stack(StackName=name, TemplateBody=_fw_template())
    stack = _wait(cfn, name)
    assert stack["StackStatus"] == "CREATE_COMPLETE", stack.get("StackStatusReason")
    out = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    r53r.disassociate_firewall_rule_group(FirewallRuleGroupAssociationId=out["AssocId"])
    r53r.delete_firewall_rule_group(FirewallRuleGroupId=out["GroupId"])
    cfn.delete_stack(StackName=name)
    assert _stack_status(cfn, name) == "GONE"


def test_cfn_rule_group_with_invalid_rule_leaves_nothing_behind(cfn, route53resolver):
    r53r = route53resolver
    group = f"rg-{uuid.uuid4().hex[:8]}"
    template = json.dumps({"Resources": {
        "Bad": {"Type": "AWS::Route53Resolver::FirewallDomainList", "Properties": {"Name": "bad"}},
        "Group": {"Type": "AWS::Route53Resolver::FirewallRuleGroup", "Properties": {
            "Name": group, "FirewallRules": [
                {"Action": "BLOCK", "FirewallDomainListId": {"Ref": "Bad"}, "Priority": 100}]}}}})
    name = f"fwbad-{uuid.uuid4().hex[:8]}"
    cfn.create_stack(StackName=name, TemplateBody=template, OnFailure="DO_NOTHING")
    assert _stack_status(cfn, name) == "CREATE_FAILED"
    assert [g for g in r53r.list_firewall_rule_groups()["FirewallRuleGroups"] if g["Name"] == group] == []


def test_cfn_rule_group_refuses_two_rules_on_one_domain_list(cfn, route53resolver):
    template = json.dumps({"Resources": {
        "Bad": {"Type": "AWS::Route53Resolver::FirewallDomainList", "Properties": {"Name": "bad"}},
        "Group": {"Type": "AWS::Route53Resolver::FirewallRuleGroup", "Properties": {
            "Name": f"rg-{uuid.uuid4().hex[:8]}", "FirewallRules": [
                {"Action": "ALLOW", "FirewallDomainListId": {"Ref": "Bad"}, "Priority": 100},
                {"Action": "ALLOW", "FirewallDomainListId": {"Ref": "Bad"}, "Priority": 200}]}}}})
    name = f"fwdup-{uuid.uuid4().hex[:8]}"
    cfn.create_stack(StackName=name, TemplateBody=template, OnFailure="DO_NOTHING")
    assert _stack_status(cfn, name) == "CREATE_FAILED"


def test_cfn_counts_are_numbers():
    from ministack.services.cloudformation import provisioners as p
    _, dl_attrs = p._r53r_domain_list_create("L", {"Name": "n", "Domains": ["a.example", "b.example"]}, "s")
    _, rg_attrs = p._r53r_rule_group_create("G", {"Name": "n"}, "s")
    assert dl_attrs["DomainCount"] == 2 and isinstance(dl_attrs["DomainCount"], int)
    assert rg_attrs["RuleCount"] == 0 and isinstance(rg_attrs["RuleCount"], int)


def test_cfn_firewall_config(cfn, route53resolver, ec2):
    r53r = route53resolver
    name = f"fwcfg-{uuid.uuid4().hex[:8]}"

    def template(fail_open):
        return json.dumps({"Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.89.0.0/16"}},
            "Config": {"Type": "AWS::Route53Resolver::FirewallConfig", "Properties": {
                "ResourceId": {"Ref": "Vpc"}, "FirewallFailOpen": fail_open}}},
            "Outputs": {
                "VpcId": {"Value": {"Ref": "Vpc"}}, "ConfigId": {"Value": {"Ref": "Config"}},
                "GetAttId": {"Value": {"Fn::GetAtt": ["Config", "Id"]}},
                "Owner": {"Value": {"Fn::GetAtt": ["Config", "OwnerId"]}},
                "Arn": {"Value": {"Fn::GetAtt": ["Config", "Arn"]}}}})

    cfn.create_stack(StackName=name, TemplateBody=template("ENABLED"))
    stack = _wait(cfn, name)
    assert stack["StackStatus"] == "CREATE_COMPLETE", stack.get("StackStatusReason")
    out = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    config = r53r.get_firewall_config(ResourceId=out["VpcId"])["FirewallConfig"]
    assert config["FirewallFailOpen"] == "ENABLED"
    assert out["ConfigId"] == out["GetAttId"] == config["Id"]
    assert out["Owner"] == config["OwnerId"]
    assert out["Arn"].endswith(f":firewall-config/{config['Id']}")

    cfn.update_stack(StackName=name, TemplateBody=template("DISABLED"))
    assert _wait(cfn, name)["StackStatus"] == "UPDATE_COMPLETE"
    assert r53r.get_firewall_config(ResourceId=out["VpcId"])["FirewallConfig"]["FirewallFailOpen"] == "DISABLED"

    cfn.delete_stack(StackName=name)
    assert _stack_status(cfn, name) == "GONE"


# ---------------------------------------------------------------------------
# IAM permissions
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("operation, body, expected", [
    ("GetFirewallConfig", {"ResourceId": "vpc-1"}, ["firewall-config/vpc-1"]),
    ("UpdateFirewallConfig", {"ResourceId": "vpc-1", "FirewallFailOpen": "DISABLED"}, ["firewall-config/vpc-1"]),
    ("ListFirewallConfigs", {}, ["*"]),
    ("CreateFirewallDomainList", {"Name": "n"}, ["firewall-domain-list/*"]),
    ("UpdateFirewallDomains", {"FirewallDomainListId": "dl"}, ["firewall-domain-list/dl"]),
    ("ListFirewallDomainLists", {}, ["*"]),
    ("CreateFirewallRuleGroup", {"Name": "n"}, ["firewall-rule-group/*"]),
    ("ListFirewallRules", {"FirewallRuleGroupId": "rg"}, ["firewall-rule-group/rg"]),
    ("CreateFirewallRule", {"FirewallRuleGroupId": "rg", "FirewallDomainListId": "dl"},
     ["firewall-rule-group/rg", "firewall-domain-list/dl"]),
    ("DeleteFirewallRule", {"FirewallRuleGroupId": "rg"}, ["firewall-rule-group/rg"]),
    ("AssociateFirewallRuleGroup", {"FirewallRuleGroupId": "rg", "VpcId": "vpc-1"},
     ["firewall-rule-group-association/*"]),
    ("UpdateFirewallRuleGroupAssociation", {"FirewallRuleGroupAssociationId": "as"},
     ["firewall-rule-group-association/as"]),
    ("ListFirewallRuleGroupAssociations", {"FirewallRuleGroupId": "rg", "VpcId": "vpc-1"}, ["*"]),
    ("TagResource", {"ResourceArn": "arn:aws:route53resolver:us-east-1:123:firewall-rule-group/rg"},
     ["firewall-rule-group/rg"]),
    ("DeleteFirewallRuleGroup", {"FirewallRuleGroupId": "rg", "FirewallDomainListId": "dl"},
     ["firewall-rule-group/rg"]),
    ("DisassociateFirewallRuleGroup", {"FirewallRuleGroupAssociationId": "as", "FirewallRuleGroupId": "rg"},
     ["firewall-rule-group-association/as"]),
    ("GetFirewallConfig", {}, ["*"]),
    ("GetFirewallConfig", [], ["*"]),
])
def test_iam_resources(operation, body, expected):
    from ministack.core.iam_actions import extract_resource_arn, route53resolver_resource_arns

    prefix = "arn:aws:route53resolver:us-east-1:123:"
    arns = [r if r == "*" else prefix + r for r in expected]
    raw = json.dumps(body).encode()
    headers = {"x-amz-target": f"Route53Resolver.{operation}"}
    assert route53resolver_resource_arns(headers, raw, "us-east-1", "123") == arns
    assert extract_resource_arn("route53resolver", "POST", "/", headers, raw, {}, "us-east-1", "123") == arns[0]


def test_iam_action_is_the_operation_that_runs():
    from ministack.core.iam_actions import extract_iam_action

    headers = {"x-amz-target": "Route53Resolver.UpdateFirewallConfig"}
    query = {"Action": ["ListFirewallConfigs"]}
    assert extract_iam_action("route53resolver", "POST", "/", headers, b"{}", query
                              ) == "route53resolver:UpdateFirewallConfig"


@pytest.mark.auth_contract
def test_firewall_config_permissions(ec2, iam_user, auth_enabled):
    vpc, other = _vpc(ec2), _vpc(ec2)
    prefix = "arn:aws:route53resolver:us-east-1:000000000000:firewall-config/"
    actions = ["route53resolver:UpdateFirewallConfig", "route53resolver:GetFirewallConfig"]
    for resource, allowed in ((prefix + "*", (vpc, other)), (prefix + vpc, (vpc,))):
        client = iam_user(policy={"Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}]}
                          ).client("route53resolver")
        for vpc_id in (vpc, other):
            if auth_enabled and vpc_id not in allowed:
                with pytest.raises(ClientError) as exc:
                    client.get_firewall_config(ResourceId=vpc_id)
                assert "AccessDenied" in _code(exc)
            else:
                client.update_firewall_config(ResourceId=vpc_id, FirewallFailOpen="DISABLED")
                assert client.get_firewall_config(ResourceId=vpc_id)["FirewallConfig"]["ResourceId"] == vpc_id


@pytest.mark.auth_contract
def test_firewall_rule_needs_group_and_domain_list(route53resolver, iam_user, auth_enabled):
    group, domains, other = _rule_group(route53resolver), _domain_list(route53resolver), _domain_list(route53resolver)
    client = iam_user(policy={"Statement": [{"Effect": "Allow", "Action": "route53resolver:CreateFirewallRule",
                                             "Resource": [group["Arn"], domains["Arn"]]}]}).client("route53resolver")

    def create(domain_list, priority):
        client.create_firewall_rule(CreatorRequestId=_name("req"), FirewallRuleGroupId=group["Id"], Name="r",
                                    FirewallDomainListId=domain_list["Id"], Priority=priority, Action="ALLOW")

    create(domains, 1)
    if auth_enabled:
        with pytest.raises(ClientError) as exc:
            create(other, 2)
        assert "AccessDenied" in _code(exc)
    else:
        create(other, 2)
