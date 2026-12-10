// Local rules from the web page: up to RULES_CAPACITY names, each covering
// the name and its subdomains. Allow wins over deny and over the list. They
// live in RAM and clear on restart.
#pragma once

#include <stdbool.h>
#include <stddef.h>

#define RULES_CAPACITY 16u
#define RULES_NAME_MAX 253u

typedef enum {
    RULE_NONE = 0,
    RULE_DENY,
    RULE_ALLOW,
} rule_type_t;

typedef enum {
    RULES_NO_MATCH = 0,
    RULES_DENY,
    RULES_ALLOW,
} rules_match_t;

typedef enum {
    RULES_OK = 0,
    RULES_INVALID, // not a plain domain name
    RULES_FULL,
} rules_set_t;

// One rule per name; RULE_NONE removes it. The name is normalized first
// (lowercase, no trailing dot); only letters, digits, '-' and '_' are
// accepted, so a stored name is safe in HTML and in a form value.
rules_set_t rules_set(const char *domain, rule_type_t type);

// For a normalized name: the rule that covers it, if any.
rules_match_t rules_check(const char *domain);

bool rules_any_deny(void);

// Rule in slot [0, RULES_CAPACITY), or NULL if the slot is free.
const char *rules_get(size_t slot, rule_type_t *type);

void rules_clear(void); // for tests
