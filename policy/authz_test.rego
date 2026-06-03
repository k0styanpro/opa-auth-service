package authz

import rego.v1

test_reader_get_allowed if {
	allow with input as {
		"method": "GET",
		"path": "/resource",
		"roles": ["reader"],
	}
}

test_reader_post_denied if {
	not allow with input as {
		"method": "POST",
		"path": "/resource",
		"roles": ["reader"],
	}
}

test_admin_post_allowed if {
	allow with input as {
		"method": "POST",
		"path": "/resource",
		"roles": ["admin"],
	}
}

test_unknown_role_denied if {
	not allow with input as {
		"method": "GET",
		"path": "/resource",
		"roles": ["guest"],
	}
}
