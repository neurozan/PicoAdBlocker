#include "rules.h"

#include <string.h>

typedef struct {
    char domain[RULES_NAME_MAX + 1u];
    rule_type_t type;
} rule_t;

static rule_t s_rules[RULES_CAPACITY];

// Plain DNS names: letters, digits, '-' (not at a label edge) and '_', at
// least two labels. These characters need no escaping in HTML or forms.
static bool normalize(const char *input, char *out)
{
    size_t len = strlen(input);
    if (len && input[len - 1u] == '.') {
        --len;
    }
    if (len > RULES_NAME_MAX) {
        return false;
    }

    size_t label = 0;
    bool dotted = false;
    for (size_t i = 0; i <= len; ++i) {
        char c = i == len ? '.' : input[i];
        if (c == '.') {
            if (!label || label > 63u || out[i - 1u] == '-') {
                return false;
            }
            label = 0;
            dotted |= i != len;
        } else {
            if (c >= 'A' && c <= 'Z') {
                c = (char)(c - 'A' + 'a');
            }
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '_' || (c == '-' && label))) {
                return false;
            }
            ++label;
        }
        out[i] = c;
    }
    out[len] = '\0';
    return dotted;
}

rules_set_t rules_set(const char *domain, rule_type_t type)
{
    char name[RULES_NAME_MAX + 1u];
    if ((unsigned)type > RULE_ALLOW || !normalize(domain, name)) {
        return RULES_INVALID;
    }

    size_t slot = RULES_CAPACITY;
    for (size_t i = 0; i < RULES_CAPACITY; ++i) {
        if (s_rules[i].type == RULE_NONE) {
            if (slot == RULES_CAPACITY) {
                slot = i;
            }
        } else if (strcmp(s_rules[i].domain, name) == 0) {
            slot = i;
            break;
        }
    }
    if (slot == RULES_CAPACITY) {
        return type == RULE_NONE ? RULES_OK : RULES_FULL;
    }
    strcpy(s_rules[slot].domain, name);
    s_rules[slot].type = type;
    return RULES_OK;
}

rules_match_t rules_check(const char *domain)
{
    rules_match_t result = RULES_NO_MATCH;
    const size_t len = strlen(domain);
    for (size_t i = 0; i < RULES_CAPACITY; ++i) {
        const rule_t *rule = &s_rules[i];
        if (rule->type == RULE_NONE) {
            continue;
        }
        const size_t n = strlen(rule->domain);
        if (len >= n && (len == n || domain[len - n - 1u] == '.') &&
            strcmp(domain + len - n, rule->domain) == 0) {
            if (rule->type == RULE_ALLOW) {
                return RULES_ALLOW;
            }
            result = RULES_DENY;
        }
    }
    return result;
}

bool rules_any_deny(void)
{
    for (size_t i = 0; i < RULES_CAPACITY; ++i) {
        if (s_rules[i].type == RULE_DENY) {
            return true;
        }
    }
    return false;
}

const char *rules_get(size_t slot, rule_type_t *type)
{
    if (slot >= RULES_CAPACITY || s_rules[slot].type == RULE_NONE) {
        return NULL;
    }
    *type = s_rules[slot].type;
    return s_rules[slot].domain;
}

void rules_clear(void)
{
    memset(s_rules, 0, sizeof s_rules);
}
