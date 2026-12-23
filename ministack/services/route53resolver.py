"""
Route 53 Resolver DNS Firewall: domain lists, rule groups with their rules, rule group associations with VPCs, and
the per-VPC firewall config (fail open or closed).

The isolated VPC resolver reads this configuration on each query. Domain lists, rule groups and associations also come
from the AWS::Route53Resolver::FirewallDomainList, FirewallRuleGroup and FirewallRuleGroupAssociation
provisioners, and the VPC firewall config from AWS::Route53Resolver::FirewallConfig. Wire shapes follow the botocore `route53resolver` model (json protocol, target prefix
Route53Resolver) and the CloudFormation resource reference. Resolver endpoints and rules are not implemented.
"""

import copy
import json
import logging
import re
import secrets

from ministack.core.responses import (
    AccountRegionScopedDict,
    error_response_json,
    get_account_id,
    get_region,
    json_response,
    now_iso,
)

logger = logging.getLogger("route53resolver")

_CONTENT_TYPE = "application/x-amz-json-1.1"

_domain_lists = AccountRegionScopedDict()   # id -> FirewallDomainList
_domains = AccountRegionScopedDict()        # domain list id -> [domain names]
_rule_groups = AccountRegionScopedDict()    # id -> FirewallRuleGroup
_rules = AccountRegionScopedDict()          # rule group id -> [FirewallRule]
_associations = AccountRegionScopedDict()   # id -> FirewallRuleGroupAssociation
_tags = AccountRegionScopedDict()           # resource ARN -> {key: value}
_firewall_configs = AccountRegionScopedDict()  # VPC id -> FirewallConfig

_NAME = re.compile(r"(?!^[0-9]+$)([a-zA-Z0-9\-_' ']+)")
_ACTIONS = ("ALLOW", "BLOCK", "ALERT")
_BLOCK_RESPONSES = ("NODATA", "NXDOMAIN", "OVERRIDE")
_RULE_FIELDS = ("Name", "Priority", "Action", "BlockResponse", "BlockOverrideDomain", "BlockOverrideDnsType",
                "BlockOverrideTtl", "FirewallDomainRedirectionAction", "Qtype", "DnsThreatProtection",
                "ConfidenceThreshold")
_ASSOCIATION_PRIORITIES = range(101, 9900)  # AWS excludes 100 and 9900
_PROTECTED = ("[RSLVR-02307] The DNS Firewall rule group association is under mutation protection. "
              "Remove the mutation protection and try again.")
_PAGE_MAX = 100
_FAIL_OPEN = ("ENABLED", "DISABLED", "USE_LOCAL_RESOURCE_SETTING")
_CONFIG_PAGE = range(5, 11)  # ListFirewallConfigs MaxResults in the botocore model


class ResolverError(ValueError):
    """An API error: the exception name AWS answers with and its message."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def reset():
    for store in (_domain_lists, _domains, _rule_groups, _rules, _associations, _tags, _firewall_configs):
        store.clear()


def get_state():
    return copy.deepcopy({"domain_lists": _domain_lists, "domains": _domains, "rule_groups": _rule_groups,
                          "rules": _rules, "associations": _associations, "tags": _tags,
                          "firewall_configs": _firewall_configs})


def load_persisted_state(data):
    _domain_lists.update(data.get("domain_lists", {}))
    _domains.update(data.get("domains", {}))
    _rule_groups.update(data.get("rule_groups", {}))
    _rules.update(data.get("rules", {}))
    _associations.update(data.get("associations", {}))
    _tags.update(data.get("tags", {}))
    _firewall_configs.update(data.get("firewall_configs", {}))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _new_id(prefix):
    return f"{prefix}-{secrets.token_hex(9)[:17]}"


def _arn(kind, resource_id):
    return f"arn:aws:route53resolver:{get_region()}:{get_account_id()}:{kind}/{resource_id}"


def _not_found(what, resource_id):
    return ResolverError("ResourceNotFoundException", f"Can't find the resource with ID '{resource_id}'")


def _validate_name(name):
    if not name or len(name) > 64 or not _NAME.fullmatch(name):
        raise ResolverError("ValidationException", f"Invalid name: '{name}'")


def _tag_list(tags):
    return {t["Key"]: t.get("Value", "") for t in tags or []}


def _finish(record, message):
    """Settle a record: AWS moves an UPDATING resource to COMPLETE some seconds later, Ministack on the next read."""
    record["Status"] = "COMPLETE"
    record["StatusMessage"] = message
    return record


def _settle(record, message):
    return _finish(record, message) if record["Status"] == "UPDATING" else record


def _view(record, hidden=()):
    return {k: v for k, v in record.items() if k not in hidden}


def _touch(record):
    record["ModificationTime"] = now_iso()


def _page(items, data, key, sizes=range(1, _PAGE_MAX + 1)):
    """One page of a list result, with the NextToken the SDK sends back (an offset)."""
    limit = data.get("MaxResults") or _PAGE_MAX
    if data.get("MaxResults") and limit not in sizes:
        raise ResolverError("ValidationException",
                            f"MaxResults must be between {sizes.start} and {sizes.stop - 1}")
    token = data.get("NextToken")
    try:
        start = int(token) if token else 0
    except ValueError:
        raise ResolverError("ValidationException", f"Invalid NextToken: {token}") from None
    out = {key: items[start:start + limit]}
    if start + limit < len(items):
        out["NextToken"] = str(start + limit)
    return out


def _enum(value, allowed, field):
    if value not in allowed:
        raise ResolverError("ValidationException",
                            f"Invalid {field}: '{value}'. Valid values are [{', '.join(allowed)}]")


# ---------------------------------------------------------------------------
# Domain lists
# ---------------------------------------------------------------------------

def create_domain_list(name, creator_request_id, tags=None, domains=None):
    _validate_name(name)
    list_id = _new_id("rslvr-fdl")
    now = now_iso()
    _domain_lists[list_id] = {
        "Id": list_id, "Arn": _arn("firewall-domain-list", list_id), "Name": name, "DomainCount": 0,
        "Status": "COMPLETE", "StatusMessage": "Created Firewall Domain List",
        "CreatorRequestId": creator_request_id, "CreationTime": now, "ModificationTime": now,
    }
    _domains[list_id] = []
    _tags[_domain_lists[list_id]["Arn"]] = _tag_list(tags)
    if domains:
        update_domains(list_id, "ADD", domains)
    return _domain_lists[list_id]


def _stored_domain_list(list_id):
    record = _domain_lists.get(list_id)
    if record is None:
        raise _not_found("domain list", list_id)
    return record


def _domain_list(list_id):
    return _settle(_stored_domain_list(list_id), "Finished domain list update")


def finish_domain_list(record):
    return _finish(record, "Finished domain list update")


def _normalise_domain(domain):
    """AWS stores domain names lowercase with a trailing dot."""
    domain = domain.lower()
    return domain if domain.endswith(".") else domain + "."


def update_domains(list_id, operation, domains):
    """Returns the list as it stood before the change, which is what AWS answers; the list then reads UPDATING
    until its next read."""
    record = _stored_domain_list(list_id)
    _enum(operation, ("ADD", "REMOVE", "REPLACE"), "Operation")
    before = dict(record)
    names = {_normalise_domain(d) for d in domains}
    current = set(_domains[list_id])
    _domains[list_id] = sorted(current | names if operation == "ADD" else current - names if operation == "REMOVE"
                               else names)
    record["DomainCount"] = len(_domains[list_id])
    record["Status"], record["StatusMessage"] = "UPDATING", "Updating the Firewall Domain List"
    _touch(record)
    return before


def delete_domain_list(list_id):
    record = _domain_list(list_id)
    for group_id, rules in _rules.items():
        if any(r["FirewallDomainListId"] == list_id for r in rules):
            raise ResolverError("ConflictException", "[RSLVR-02304] The DNS Firewall domain list is associated "
                                f'with a DNS Firewall rule : "{group_id}". Delete the rule and then try again.')
    _domain_lists.pop(list_id)
    _domains.pop(list_id, None)
    _tags.pop(record["Arn"], None)
    return {**record, "Status": "DELETING", "StatusMessage": "Deleting the Firewall Domain List"}


# ---------------------------------------------------------------------------
# Rule groups and rules
# ---------------------------------------------------------------------------

def create_rule_group(name, creator_request_id, tags=None):
    _validate_name(name)
    group_id = _new_id("rslvr-frg")
    now = now_iso()
    _rule_groups[group_id] = {
        "Id": group_id, "Arn": _arn("firewall-rule-group", group_id), "Name": name, "RuleCount": 0,
        "Status": "COMPLETE", "StatusMessage": "Created Firewall Rule Group", "OwnerId": get_account_id(),
        "CreatorRequestId": creator_request_id, "ShareStatus": "NOT_SHARED",
        "CreationTime": now, "ModificationTime": now,
    }
    _rules[group_id] = []
    _tags[_rule_groups[group_id]["Arn"]] = _tag_list(tags)
    return _rule_groups[group_id]


def _rule_group(group_id):
    record = _rule_groups.get(group_id)
    if record is None:
        raise _not_found("rule group", group_id)
    return _settle(record, "Finished rule group update")


def finish_rule_group(record):
    return _finish(record, "Finished rule group update")


def delete_rule_group(group_id):
    record = _rule_group(group_id)
    if any(a["FirewallRuleGroupId"] == group_id for a in _associations.values()):
        if _rules[group_id]:
            raise ResolverError("ConflictException", "[RSLVR-02103] The DNS Firewall rule group has an associated "
                                f'rule: "{group_id}". Delete the rule and try again later.')
        raise ResolverError("ConflictException", "[RSLVR-02101] The DNS Firewall rule group is associated to a "
                            f'VPC: "{group_id}". Delete the association and try again later.')
    _rule_groups.pop(group_id)
    _rules.pop(group_id, None)
    _tags.pop(record["Arn"], None)
    return record


def _validate_rule(spec):
    _enum(spec.get("Action"), _ACTIONS, "Action")
    if spec["Action"] != "BLOCK" and spec.get("BlockResponse"):
        raise ResolverError("ValidationException",
                            "[RSLVR-02010] You can't provide a block option if the ACTION is ALLOW or ALERT.")
    if spec["Action"] == "BLOCK":
        if not spec.get("BlockResponse"):
            raise ResolverError("ValidationException", "[RSLVR-02016] Your block option BLOCK RESPONSE is not valid.")
        _enum(spec["BlockResponse"], _BLOCK_RESPONSES, "BlockResponse")
        if spec["BlockResponse"] == "OVERRIDE" and not all(
                spec.get(f) is not None for f in ("BlockOverrideDomain", "BlockOverrideDnsType", "BlockOverrideTtl")):
            raise ResolverError("ValidationException", "[RSLVR-02014] Your block option DNS type is not valid.")
        if spec["BlockResponse"] != "OVERRIDE" and (spec.get("BlockOverrideDomain")
                                                    or spec.get("BlockOverrideDnsType")):
            raise ResolverError("ValidationException", "[RSLVR-02012] You can’t specify an override DNS type or "
                                "an override domain when you are using NODATA or NXDOMAIN.")
    if spec.get("Name") is not None:
        _validate_name(spec["Name"])


def _domain_list_id(spec):
    """Rules are keyed on a domain list; the model's alternative, DnsThreatProtection, is not supported."""
    if spec.get("FirewallDomainListId") is None:
        raise ResolverError("ValidationException", "FirewallDomainListId is not specified: "
                            "DnsThreatProtection and FirewallRuleType are not supported")
    return spec["FirewallDomainListId"]


def _find_rule(group_id, domain_list_id, qtype=None):
    for rule in _rules[group_id]:
        if rule["FirewallDomainListId"] == domain_list_id and rule.get("Qtype") == qtype:
            return rule
    return None


def _check_priority(group_id, priority, ignore=None):
    if any(r["Priority"] == priority for r in _rules[group_id] if r is not ignore):
        raise ResolverError("ValidationException", "[RSLVR-02203] The DNS Firewall rule group already has a rule "
                            f'associated with the same priority: "{group_id}". Provide another priority.')


def _domain_list_taken(group_id, domain_list_id):
    return ResolverError("ValidationException", f"[RSLVR-02202] You can\u2019t associate a rule with this DNS "
                         f'Firewall rule group "{group_id}". It already has a rule associated with the domain '
                         f'list "{domain_list_id}".')


def _refresh_rule_count(group_id):
    """A rule change leaves the group UPDATING until its next read."""
    group = _rule_groups[group_id]
    group["RuleCount"] = len(_rules[group_id])
    group["Status"], group["StatusMessage"] = "UPDATING", "Updating Firewall Rule Group"
    _touch(group)


def create_rule(group_id, domain_list_id, creator_request_id, spec):
    _rule_group(group_id)
    _domain_list(_domain_list_id({"FirewallDomainListId": domain_list_id}))
    _validate_rule(spec)
    _check_priority(group_id, spec["Priority"])
    if any(r["FirewallDomainListId"] == domain_list_id for r in _rules[group_id]):
        raise _domain_list_taken(group_id, domain_list_id)
    now = now_iso()
    rule = {"FirewallRuleGroupId": group_id, "FirewallDomainListId": domain_list_id,
            **{f: spec[f] for f in _RULE_FIELDS if spec.get(f) is not None},
            "CreatorRequestId": creator_request_id, "CreationTime": now, "ModificationTime": now}
    _rules[group_id].append(rule)
    _rules[group_id].sort(key=lambda r: r["Priority"])
    _refresh_rule_count(group_id)
    return rule


def update_rule(group_id, domain_list_id, spec):
    _rule_group(group_id)
    rule = _find_rule(group_id, domain_list_id, spec.get("Qtype"))
    if rule is None:
        raise _not_found("rule", domain_list_id)
    merged = {**{f: rule[f] for f in _RULE_FIELDS if f in rule}, **{k: v for k, v in spec.items() if v is not None}}
    if merged["Action"] != "BLOCK":
        for f in ("BlockResponse", "BlockOverrideDomain", "BlockOverrideDnsType", "BlockOverrideTtl"):
            if spec.get(f) is None:
                merged.pop(f, None)
    _validate_rule(merged)
    _check_priority(group_id, merged["Priority"], ignore=rule)
    for f in _RULE_FIELDS:
        rule.pop(f, None)
    rule.update({f: merged[f] for f in _RULE_FIELDS if f in merged})
    _touch(rule)
    _rules[group_id].sort(key=lambda r: r["Priority"])
    _refresh_rule_count(group_id)
    return rule


def delete_rule(group_id, domain_list_id, qtype=None):
    _rule_group(group_id)
    rule = _find_rule(group_id, domain_list_id, qtype)
    if rule is None:
        raise _not_found("rule", domain_list_id)
    _rules[group_id].remove(rule)
    _refresh_rule_count(group_id)
    return rule


def validate_rules(specs):
    """Check a CloudFormation FirewallRules list before anything is created or changed."""
    priorities = [s["Priority"] for s in specs]
    if len(set(priorities)) != len(priorities):
        raise ResolverError("ValidationException", "[RSLVR-02203] The DNS Firewall rule group already has a rule "
                            "associated with the same priority. Provide another priority.")
    lists = [s.get("FirewallDomainListId") for s in specs]
    for spec in specs:
        _domain_list(_domain_list_id(spec))
        _validate_rule(spec)
        if lists.count(spec["FirewallDomainListId"]) > 1:
            raise ResolverError("ValidationException", "[RSLVR-02202] You can\u2019t associate a rule with this DNS "
                                "Firewall rule group. It already has a rule associated with the domain list "
                                f'"{spec["FirewallDomainListId"]}".')


def set_rules(group_id, specs):
    """Make a rule group hold exactly these rules (the CloudFormation FirewallRules property).
    A rule for a domain list the group already has keeps its creation time."""
    _rule_group(group_id)
    validate_rules(specs)
    old = {(r["FirewallDomainListId"], r.get("Qtype")): r for r in _rules[group_id]}
    rules = []
    now = now_iso()
    for spec in specs:
        previous = old.get((spec["FirewallDomainListId"], spec.get("Qtype")))
        rules.append({"FirewallRuleGroupId": group_id, "FirewallDomainListId": spec["FirewallDomainListId"],
                      **{f: spec[f] for f in _RULE_FIELDS if spec.get(f) is not None},
                      "CreatorRequestId": previous["CreatorRequestId"] if previous else "",
                      "CreationTime": previous["CreationTime"] if previous else now, "ModificationTime": now})
    _rules[group_id] = sorted(rules, key=lambda r: r["Priority"])
    _refresh_rule_count(group_id)


# ---------------------------------------------------------------------------
# Associations
# ---------------------------------------------------------------------------

def _vpc_exists(vpc_id):
    from ministack.services import ec2
    return vpc_id in ec2._vpcs


def _validate_association_priority(priority, vpc_id, ignore=None):
    if priority not in _ASSOCIATION_PRIORITIES:
        raise ResolverError("ValidationException", "[RSLVR-02017] The priority value you provided is reserved. "
                            'Provide a number between "100" and "9900".')
    for other in _associations.values():
        if other is not ignore and other["VpcId"] == vpc_id and other["Priority"] == priority:
            raise ResolverError("ValidationException", "[RSLVR-02303] This priority is the same with another "
                                f'association: "{other["Id"]}" . Try again with another priority number.')


def create_association(group_id, vpc_id, creator_request_id, priority, name, mutation_protection="DISABLED",
                       tags=None):
    _rule_group(group_id)
    if not _vpc_exists(vpc_id):
        raise _not_found("VPC", vpc_id)
    _validate_name(name)
    _enum(mutation_protection, ("ENABLED", "DISABLED"), "MutationProtection")
    for other in _associations.values():
        if other["VpcId"] == vpc_id and other["FirewallRuleGroupId"] == group_id:
            raise ResolverError("ValidationException", f"[RSLVR-02302] This DNS Firewall rule group can\u2019t be "
                                f'associated to a VPC: "{vpc_id}". It is already associated to VPC "{group_id}". '
                                "Try again with another VPC or DNS Firewall rule group.")
    _validate_association_priority(priority, vpc_id)
    assoc_id = _new_id("rslvr-frgassoc")
    now = now_iso()
    _associations[assoc_id] = {
        "Id": assoc_id, "Arn": _arn("firewall-rule-group-association", assoc_id),
        "FirewallRuleGroupId": group_id, "VpcId": vpc_id, "Name": name, "Priority": priority,
        "MutationProtection": mutation_protection, "Status": "UPDATING",
        "StatusMessage": "Creating Firewall Rule Group Association",
        "CreatorRequestId": creator_request_id, "CreationTime": now, "ModificationTime": now,
    }
    _tags[_associations[assoc_id]["Arn"]] = _tag_list(tags)
    return _associations[assoc_id]


def settle_association(record):
    """A new association answers UPDATING; AWS takes about a minute to settle it, Ministack the next read, which
    finds it COMPLETE with AWS's final message."""
    return _settle(record, "Finished rule group association update")


def _association(assoc_id):
    record = _associations.get(assoc_id)
    if record is None:
        raise _not_found("association", assoc_id)
    return settle_association(record)


def update_association(assoc_id, priority=None, name=None, mutation_protection=None):
    record = _association(assoc_id)
    if record["MutationProtection"] == "ENABLED" and mutation_protection != "DISABLED":
        raise ResolverError("ValidationException", _PROTECTED)
    if mutation_protection is not None:
        _enum(mutation_protection, ("ENABLED", "DISABLED"), "MutationProtection")
        record["MutationProtection"] = mutation_protection
    if priority is not None:
        _validate_association_priority(priority, record["VpcId"], ignore=record)
        record["Priority"] = priority
    if name is not None:
        _validate_name(name)
        record["Name"] = name
    _touch(record)
    return record


def delete_association(assoc_id):
    record = _association(assoc_id)
    if record["MutationProtection"] == "ENABLED":
        raise ResolverError("ValidationException", _PROTECTED)
    _associations.pop(assoc_id)
    _tags.pop(record["Arn"], None)
    return {**record, "Status": "DELETING", "StatusMessage": "Deleting the Firewall Rule Group Association"}


# ---------------------------------------------------------------------------
# Firewall config
# ---------------------------------------------------------------------------

def config_arn(config):
    return _arn("firewall-config", config["Id"])


def _firewall_config(vpc_id):
    """The VPC's config. AWS keeps one per VPC, fail closed until changed; Ministack creates it on first use."""
    if not vpc_id or not _vpc_exists(vpc_id):
        _firewall_configs.pop(vpc_id, None)  # the VPC is gone and its config with it
        raise _not_found("VPC", vpc_id)
    if vpc_id not in _firewall_configs:
        _firewall_configs[vpc_id] = {"Id": _new_id("rslvr-fc"), "ResourceId": vpc_id, "OwnerId": get_account_id(),
                                     "FirewallFailOpen": "DISABLED"}
    return _firewall_configs[vpc_id]


def update_firewall_config(vpc_id, fail_open):
    _enum(fail_open, _FAIL_OPEN, "FirewallFailOpen")
    config = _firewall_config(vpc_id)
    config["FirewallFailOpen"] = fail_open
    return config


# ---------------------------------------------------------------------------
# Tags
# ---------------------------------------------------------------------------

def _tagged(arn):
    if arn not in _tags:
        raise ResolverError("ResourceNotFoundException", f"Can't find the resource with ARN '{arn}'")
    return _tags[arn]


def set_tags(arn, tags):
    _tagged(arn).update(_tag_list(tags))


def sync_tags(arn, old_tags, new_tags):
    """Apply a CloudFormation Tags change: keys the template dropped go, the rest are set."""
    store = _tagged(arn)
    old, new = _tag_list(old_tags), _tag_list(new_tags)
    for key in old.keys() - new.keys():
        store.pop(key, None)
    store.update(new)


# ---------------------------------------------------------------------------
# API handlers
# ---------------------------------------------------------------------------

def _create_firewall_domain_list(data):
    record = create_domain_list(data.get("Name"), data.get("CreatorRequestId"), data.get("Tags"))
    return {"FirewallDomainList": record}


def _get_firewall_domain_list(data):
    return {"FirewallDomainList": _domain_list(data.get("FirewallDomainListId"))}


def _list_firewall_domain_lists(data):
    items = [_view(r, ("DomainCount", "Status", "StatusMessage", "CreationTime", "ModificationTime"))
             for r in _domain_lists.values()]
    return _page(items, data, "FirewallDomainLists")


def _delete_firewall_domain_list(data):
    return {"FirewallDomainList": delete_domain_list(data.get("FirewallDomainListId"))}


def _update_firewall_domains(data):
    record = update_domains(data.get("FirewallDomainListId"), data.get("Operation"), data.get("Domains") or [])
    return {k: record[k] for k in ("Id", "Name", "Status", "StatusMessage")}


def _list_firewall_domains(data):
    list_id = data.get("FirewallDomainListId")
    _domain_list(list_id)
    return _page(sorted(_domains[list_id]), data, "Domains")


def _create_firewall_rule_group(data):
    return {"FirewallRuleGroup": create_rule_group(data.get("Name"), data.get("CreatorRequestId"), data.get("Tags"))}


def _get_firewall_rule_group(data):
    return {"FirewallRuleGroup": _rule_group(data.get("FirewallRuleGroupId"))}


def _list_firewall_rule_groups(data):
    items = [_view(r, ("RuleCount", "Status", "StatusMessage", "CreationTime", "ModificationTime"))
             for r in _rule_groups.values()]
    return _page(items, data, "FirewallRuleGroups")


def _delete_firewall_rule_group(data):
    return {"FirewallRuleGroup": delete_rule_group(data.get("FirewallRuleGroupId"))}


def _rule_spec(data):
    return {f: data.get(f) for f in _RULE_FIELDS}


def _create_firewall_rule(data):
    return {"FirewallRule": create_rule(data.get("FirewallRuleGroupId"), data.get("FirewallDomainListId"),
                                        data.get("CreatorRequestId"), _rule_spec(data))}


def _update_firewall_rule(data):
    return {"FirewallRule": update_rule(data.get("FirewallRuleGroupId"), data.get("FirewallDomainListId"),
                                        _rule_spec(data))}


def _delete_firewall_rule(data):
    return {"FirewallRule": delete_rule(data.get("FirewallRuleGroupId"), data.get("FirewallDomainListId"),
                                        data.get("Qtype"))}


def _list_firewall_rules(data):
    _rule_group(data.get("FirewallRuleGroupId"))
    rules = [r for r in _rules[data["FirewallRuleGroupId"]]
             if data.get("Priority") in (None, r["Priority"]) and data.get("Action") in (None, r["Action"])]
    return _page(rules, data, "FirewallRules")


def _associate_firewall_rule_group(data):
    return {"FirewallRuleGroupAssociation": create_association(
        data.get("FirewallRuleGroupId"), data.get("VpcId"), data.get("CreatorRequestId"), data.get("Priority"),
        data.get("Name"), data.get("MutationProtection") or "DISABLED", data.get("Tags"))}


def _get_firewall_rule_group_association(data):
    return {"FirewallRuleGroupAssociation": _association(data.get("FirewallRuleGroupAssociationId"))}


def _list_firewall_rule_group_associations(data):
    items = [settle_association(a) for a in _associations.values()
             if all(data.get(f) in (None, a[k]) for f, k in (
                 ("FirewallRuleGroupId", "FirewallRuleGroupId"), ("VpcId", "VpcId"),
                 ("Priority", "Priority"), ("Status", "Status")))]
    return _page(items, data, "FirewallRuleGroupAssociations")


def _update_firewall_rule_group_association(data):
    return {"FirewallRuleGroupAssociation": update_association(
        data.get("FirewallRuleGroupAssociationId"), data.get("Priority"), data.get("Name"),
        data.get("MutationProtection"))}


def _disassociate_firewall_rule_group(data):
    return {"FirewallRuleGroupAssociation": delete_association(data.get("FirewallRuleGroupAssociationId"))}


def _get_firewall_config(data):
    return {"FirewallConfig": _firewall_config(data.get("ResourceId"))}


def _update_firewall_config(data):
    return {"FirewallConfig": update_firewall_config(data.get("ResourceId"), data.get("FirewallFailOpen"))}


def _list_firewall_configs(data):
    from ministack.services import ec2
    for vpc_id in list(_firewall_configs):  # a config goes with its VPC
        if vpc_id not in ec2._vpcs:
            del _firewall_configs[vpc_id]
    return _page([_firewall_config(vpc_id) for vpc_id in list(ec2._vpcs)], data, "FirewallConfigs", _CONFIG_PAGE)


def _tag_resource(data):
    set_tags(data.get("ResourceArn"), data.get("Tags"))
    return {}


def _untag_resource(data):
    store = _tagged(data.get("ResourceArn"))
    for key in data.get("TagKeys") or []:
        store.pop(key, None)
    return {}


def _list_tags_for_resource(data):
    tags = [{"Key": k, "Value": v} for k, v in _tagged(data.get("ResourceArn")).items()]
    return _page(tags, data, "Tags")


_HANDLERS = {
    "CreateFirewallDomainList": _create_firewall_domain_list,
    "GetFirewallDomainList": _get_firewall_domain_list,
    "ListFirewallDomainLists": _list_firewall_domain_lists,
    "DeleteFirewallDomainList": _delete_firewall_domain_list,
    "UpdateFirewallDomains": _update_firewall_domains,
    "ListFirewallDomains": _list_firewall_domains,
    "CreateFirewallRuleGroup": _create_firewall_rule_group,
    "GetFirewallRuleGroup": _get_firewall_rule_group,
    "ListFirewallRuleGroups": _list_firewall_rule_groups,
    "DeleteFirewallRuleGroup": _delete_firewall_rule_group,
    "CreateFirewallRule": _create_firewall_rule,
    "UpdateFirewallRule": _update_firewall_rule,
    "DeleteFirewallRule": _delete_firewall_rule,
    "ListFirewallRules": _list_firewall_rules,
    "AssociateFirewallRuleGroup": _associate_firewall_rule_group,
    "GetFirewallRuleGroupAssociation": _get_firewall_rule_group_association,
    "ListFirewallRuleGroupAssociations": _list_firewall_rule_group_associations,
    "UpdateFirewallRuleGroupAssociation": _update_firewall_rule_group_association,
    "DisassociateFirewallRuleGroup": _disassociate_firewall_rule_group,
    "GetFirewallConfig": _get_firewall_config,
    "UpdateFirewallConfig": _update_firewall_config,
    "ListFirewallConfigs": _list_firewall_configs,
    "TagResource": _tag_resource,
    "UntagResource": _untag_resource,
    "ListTagsForResource": _list_tags_for_resource,
}


def _error(code, message):
    return error_response_json(code, message, 400, message_key="Message", content_type=_CONTENT_TYPE)


async def handle_request(method, path, headers, body, query_params):
    target = headers.get("x-amz-target", "")
    action = target.split(".")[-1] if "." in target else ""
    try:
        data = json.loads(body) if body else {}
    except json.JSONDecodeError:
        return _error("SerializationException", "Invalid JSON")
    handler = _HANDLERS.get(action)
    if handler is None:
        return _error("InvalidRequestException", f"Unknown operation {action}")
    try:
        return json_response(handler(data), content_type=_CONTENT_TYPE)
    except ResolverError as e:
        return _error(e.code, str(e))
