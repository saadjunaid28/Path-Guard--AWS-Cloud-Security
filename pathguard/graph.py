"""Build a conservative attack graph from Terraform plan values."""
from __future__ import annotations
import fnmatch
import json
from typing import Any
from .model import Edge, Node, SecurityGraph
from .plan import resources

def _policy(value: Any) -> dict[str, Any]:
    if isinstance(value, dict): return value
    if isinstance(value, str):
        try:
            value = json.loads(value)
            return value if isinstance(value, dict) else {}
        except json.JSONDecodeError: pass
    return {}

def _public(values: Any) -> bool:
    vals = values if isinstance(values, list) else [values]
    return any(str(v) in {"0.0.0.0/0", "::/0", "*"} for v in vals)

def _allowed_actions(doc: dict[str, Any]) -> list[str]:
    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict): stmts = [stmts]
    result = []
    for stmt in stmts:
        if str(stmt.get("Effect", "")).lower() == "allow":
            acts = stmt.get("Action", [])
            result.extend(acts if isinstance(acts, list) else [acts])
    return [str(a).lower() for a in result]

def _allows(actions: list[str], wanted: str) -> bool:
    return any(fnmatch.fnmatchcase(wanted.lower(), a) for a in actions)

def _configuration_resources(plan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Index Terraform configuration resources, including nested modules."""
    found: dict[str, dict[str, Any]] = {}
    def walk(module: dict[str, Any]) -> None:
        for resource in module.get("resources", []):
            if resource.get("address"):
                found[resource["address"]] = resource
        for call in module.get("module_calls", {}).values():
            walk(call.get("module", {}))
    walk(plan.get("configuration", {}).get("root_module", {}))
    return found

def _resource_references(config: dict[str, Any] | None, attribute: str, addresses: set[str]) -> set[str]:
    """Resolve resource addresses referenced by a plan configuration expression."""
    if not config:
        return set()
    expression = config.get("expressions", {}).get(attribute, {})
    refs = expression.get("references", []) if isinstance(expression, dict) else []
    return {address for ref in refs for address in addresses if ref == address or ref.startswith(address + ".")}

def build_graph(plan: dict[str, Any], config: dict[str, Any] | None = None) -> SecurityGraph:
    config = config or {}
    graph = SecurityGraph()
    config_resources = _configuration_resources(plan)
    by_type: dict[str, list[tuple[dict[str, Any], Node]]] = {}
    entries = set(map(str, config.get("entry_points", [])))
    jewels = set(map(str, config.get("crown_jewels", [])))
    sensitivity = config.get("sensitivity", {})
    for r in resources(plan):
        typ, addr, values = r.get("type", "unknown"), r.get("address", "unknown"), r.get("values") or {}
        tags = values.get("tags") or values.get("tags_all") or {}
        label = str(tags.get("Name") or tags.get("name") or addr)
        is_jewel = typ in {"aws_s3_bucket", "aws_db_instance", "aws_rds_cluster", "aws_dynamodb_table", "aws_secretsmanager_secret"}
        node = Node(addr, typ, label, values, addr in entries or label in entries,
                    addr in jewels or label in jewels or is_jewel,
                    int(sensitivity.get(addr, 3 if is_jewel else 1)))
        node.crown_jewel |= bool(tags.get("pathguard:crown-jewel") or tags.get("pathguard_crown_jewel"))
        graph.add_node(node)
        by_type.setdefault(typ, []).append((values, node))
    graph.add_node(Node("internet", "internet", "Internet", entry=True))

    public_sgs = set()
    public_sg_rules: dict[str, list[dict[str, Any]]] = {}
    security_group_addresses = {n.id for n in graph.nodes.values() if n.kind == "aws_security_group"}
    for values, sg in by_type.get("aws_security_group", []):
        for rule in values.get("ingress", []) or []:
            cidrs = (rule.get("cidr_blocks", []) or []) + (rule.get("ipv6_cidr_blocks", []) or [])
            if _public(cidrs):
                public_sgs.update({sg.id, values.get("id"), values.get("name")})
                # Resource values may reference a security group by AWS ID or
                # name, while the graph is keyed by Terraform address. Keep
                # the ingress rules reachable through every identifier.
                for identifier in (sg.id, values.get("id"), values.get("name")):
                    if identifier:
                        public_sg_rules.setdefault(identifier, []).append(rule)
                break
    # Terraform projects often define ingress in separate aws_security_group_rule resources.
    for values, rule_node in by_type.get("aws_security_group_rule", []):
        cidrs = values.get("cidr_blocks", []) or []
        cidrs += values.get("ipv6_cidr_blocks", []) or []
        if str(values.get("type", "")).lower() != "ingress" or not _public(cidrs):
            continue
        refs = _resource_references(config_resources.get(rule_node.id), "security_group_id", security_group_addresses)
        sg_ref = values.get("security_group_id")
        for _, sg in by_type.get("aws_security_group", []):
            if sg.id in refs or sg.id == sg_ref or sg.label == sg_ref:
                sg_values = next(v for v, n in by_type["aws_security_group"] if n.id == sg.id)
                public_sgs.update({sg.id, sg_values.get("id"), sg_values.get("name")})
                for identifier in (sg.id, sg_values.get("id"), sg_values.get("name")):
                    if identifier:
                        public_sg_rules.setdefault(identifier, []).append(values)

    # A public instance needs a public subnet route plus public IP assignment,
    # as well as a security group that permits internet ingress.
    route_addresses = {n.id for n in graph.nodes.values() if n.kind == "aws_route"}
    route_table_addresses = {n.id for n in graph.nodes.values() if n.kind == "aws_route_table"}
    subnet_addresses = {n.id for n in graph.nodes.values() if n.kind == "aws_subnet"}
    igw_addresses = {n.id for n in graph.nodes.values() if n.kind == "aws_internet_gateway"}
    public_route_tables: set[str] = set()
    for values, route_node in by_type.get("aws_route", []):
        default_route = values.get("destination_cidr_block") == "0.0.0.0/0" or values.get("destination_ipv6_cidr_block") == "::/0"
        route_config = config_resources.get(route_node.id)
        gateways = _resource_references(route_config, "gateway_id", igw_addresses)
        if default_route and gateways:
            public_route_tables |= _resource_references(route_config, "route_table_id", route_table_addresses)
    for values, route_table in by_type.get("aws_route_table", []):
        for route in values.get("route", []) or []:
            if (route.get("cidr_block") == "0.0.0.0/0" or route.get("ipv6_cidr_block") == "::/0") and route.get("gateway_id"):
                public_route_tables.add(route_table.id)
    public_subnets: set[str] = set()
    for values, association in by_type.get("aws_route_table_association", []):
        association_config = config_resources.get(association.id)
        associated_tables = _resource_references(association_config, "route_table_id", route_table_addresses)
        associated_subnets = _resource_references(association_config, "subnet_id", subnet_addresses)
        if associated_tables & public_route_tables:
            public_subnets |= associated_subnets
    subnet_public_ip = {n.id: bool(v.get("map_public_ip_on_launch")) for v, n in by_type.get("aws_subnet", [])}
    lambda_public = set()
    for values, permission in by_type.get("aws_lambda_permission", []):
        principal = values.get("principal")
        source_arn = values.get("source_arn")
        if principal == "*" and (not source_arn or "*" in str(source_arn)):
            lambda_public.add(values.get("function_name") or values.get("function"))
    for values, url in by_type.get("aws_lambda_function_url", []):
        if str(values.get("authorization_type", "")).upper() == "NONE":
            lambda_public.add(values.get("function_name") or values.get("function"))
    for values, workload in by_type.get("aws_instance", []) + by_type.get("aws_lambda_function", []):
        if workload.kind == "aws_instance":
            workload_config = config_resources.get(workload.id)
            attached = values.get("vpc_security_group_ids", []) or []
            attached_addresses = _resource_references(workload_config, "vpc_security_group_ids", security_group_addresses)
            has_public_sg = any(x in public_sgs for x in attached) or bool(attached_addresses & public_sgs)
            subnet_refs = _resource_references(workload_config, "subnet_id", subnet_addresses)
            has_public_subnet = any(subnet_public_ip.get(x, False) for x in (set(attached) | subnet_refs) if x in subnet_addresses)
            assigned_public_ip = values.get("associate_public_ip_address") is True or has_public_subnet
            public = assigned_public_ip and (has_public_sg or not attached and not attached_addresses)
        else:
            fname = values.get("function_name")
            public = bool(values.get("function_url_config")) or workload.id in lambda_public or fname in lambda_public
        if public or workload.entry:
            graph.add_edge(Edge("internet", workload.id, "internet_reachable", "Public ingress or configured entry point"))

    # A publicly accessible database with a public ingress security group is a direct path.
    for values, database in by_type.get("aws_db_instance", []) + by_type.get("aws_rds_cluster", []):
        attached = values.get("vpc_security_group_ids", []) or []
        db_port = values.get("port")
        exposed = any(
            sg in public_sgs and any(
                db_port is None or (int(rule.get("from_port", -1)) <= int(db_port) <= int(rule.get("to_port", -1)))
                for rule in public_sg_rules.get(sg, [])
            ) for sg in attached
        )
        if values.get("publicly_accessible") and exposed:
            graph.add_edge(Edge("internet", database.id, "internet_reachable", "Public database endpoint and internet-open security group"))

    policies = []
    for typ in ("aws_iam_role_policy", "aws_iam_policy"):
        for values, policy_node in by_type.get(typ, []):
            policies.append((policy_node, _allowed_actions(_policy(values.get("policy"))), values))
    role_actions: dict[str, list[str]] = {}
    roles = by_type.get("aws_iam_role", [])
    role_addresses = {n.id for _, n in roles}
    for role_values, role in roles:
        acts = []
        role_name = role_values.get("name") or role.label
        for pn, pa, pv in policies:
            policy_config = config_resources.get(pn.id)
            role_refs = _resource_references(policy_config, "role", role_addresses)
            if pv.get("role") in (role_name, role.label, role.id) or role.id in role_refs:
                acts.extend(pa)
                graph.add_edge(Edge(role.id, pn.id, "has_policy", "IAM policy attached to role"))
        role_actions[role.id] = acts
    role_names = {(v.get("name") or n.label): n.id for v, n in roles}
    profile_role = {(v.get("name") or n.label): v.get("role") for v, n in by_type.get("aws_iam_instance_profile", [])}
    for values, workload in by_type.get("aws_instance", []) + by_type.get("aws_lambda_function", []):
        role_ref = values.get("iam_instance_profile") if workload.kind == "aws_instance" else values.get("role")
        role_id = None
        if role_ref:
            role_id = role_names.get(profile_role.get(role_ref, ""))
            if not role_id:
                role_id = next((rid for name, rid in role_names.items() if str(role_ref).endswith("/" + name)), None)
        if not role_id: continue
        graph.add_edge(Edge(workload.id, role_id, "uses_role", "Workload uses IAM role"))
        acts = role_actions.get(role_id, [])
        for _, bucket in by_type.get("aws_s3_bucket", []):
            if any(_allows(acts, a) for a in ("s3:getobject", "s3:*", "*")):
                granted = next((a for a in acts if fnmatch.fnmatchcase("s3:getobject", a)), "s3:GetObject")
                graph.add_edge(Edge(role_id, bucket.id, "can_access", "Role allows S3 object access", granted))
        for _, target in roles:
            if _allows(acts, "sts:assumerole"):
                graph.add_edge(Edge(role_id, target.id, "can_assume", "Role allows sts:AssumeRole", "sts:AssumeRole"))
            if _allows(acts, "iam:passrole") and any(_allows(acts, x) for x in ("ec2:runinstances", "lambda:createfunction", "*")):
                graph.add_edge(Edge(role_id, target.id, "can_pass_role", "PassRole plus compute creation", "iam:PassRole"))

    for values, bucket in by_type.get("aws_s3_bucket", []):
        if values.get("acl") in {"public-read", "public-read-write"}:
            graph.add_edge(Edge("internet", bucket.id, "public_data", "Bucket ACL grants public access"))
    for values, _ in by_type.get("aws_s3_bucket_policy", []):
        doc = _policy(values.get("policy")); stmts = doc.get("Statement", [])
        if isinstance(stmts, dict): stmts = [stmts]
        is_public_read = any(
            s.get("Effect") == "Allow" and s.get("Principal") == "*" and
            _allows(
                [str(a).lower() for a in (s.get("Action") if isinstance(s.get("Action"), list) else [s.get("Action", "")])],
                "s3:getobject",
            )
            for s in stmts
        )
        if is_public_read:
            target = values.get("bucket")
            bucket = next((n for _, n in by_type.get("aws_s3_bucket", []) if n.id == target or n.label == target), None)
            if bucket: graph.add_edge(Edge("internet", bucket.id, "public_data", "Bucket policy has wildcard principal"))
    return graph
