-- Applied by chkdb. Read-only lookup for the access allowlist (users, groups, roles).
CREATE USER schuldock;
GRANT SELECT (id, "user", deleted) ON idm_user TO schuldock;
GRANT SELECT (id, name, "group", deleted) ON idm_group TO schuldock;
GRANT SELECT (user_id, group_id) ON idm_user_group TO schuldock;
GRANT SELECT (id, name) ON idm_role TO schuldock;
GRANT SELECT (user_id, role_id) ON idm_user_role TO schuldock;
