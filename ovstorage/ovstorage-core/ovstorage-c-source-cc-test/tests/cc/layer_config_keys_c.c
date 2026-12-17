/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/* The layer config key rule in the C host, against the shipped plugins: a
 * wrapper or router layer whose table holds a key its kind does not declare
 * fails the build with InvalidArgument naming the key, and the correctly
 * spelled key builds.  Each stack is declared as TOML, the way Kit's
 * default-stack.toml is, so the key reaches the builder through the config
 * loader with no schema knowledge of its own. */

#include "ovstorage.h"

#include <stdio.h>
#include <string.h>

#define REQUIRE(condition, code, reason) do { \
    if (!(condition)) { \
        result = (code); \
        fprintf(stderr, "layer config keys C contract (%d): %s\n", result, (reason)); \
        goto cleanup; \
    } \
} while (0)

typedef struct LayerKeyCase {
    /* The layer under test, named `subject`. */
    const char *kind;
    /* Its structural key: a wrapper's inner or a router's children. */
    const char *edge;
    /* TOML that sets one key on it. */
    const char *setting;
    /* The key the build must refuse by name, or NULL when it must build. */
    const char *refused;
} LayerKeyCase;

static const char wrapper_edge[] = "inner = \"file\"\n";

static const LayerKeyCase cases[] = {
    /* A misspelling used to build a cache with the 30 s default TTL. */
    {"metadata_cache", wrapper_edge, "ttl_second = 5\n", "ttl_second"},
    {"metadata_cache", wrapper_edge, "ttl_seconds = 5\n", NULL},
    /* ... and one with watch invalidation off. */
    {"metadata_cache", wrapper_edge, "watch_invalidations = true\n", "watch_invalidations"},
    {"metadata_cache", wrapper_edge, "watch_invalidation = true\n", NULL},
    {"alias", wrapper_edge,
     "[[ovstorage.layers.subject.alias]]\n"
     "from = \"alias:///v/\"\nto = \"file:///srv/data/\"\n",
     "alias"},
    {"alias", wrapper_edge,
     "[[ovstorage.layers.subject.aliases]]\n"
     "from = \"alias:///v/\"\nto = \"file:///srv/data/\"\n",
     NULL},
    {"redirect_follower", wrapper_edge, "follow_read = false\n", "follow_read"},
    {"redirect_follower", wrapper_edge, "follow_reads = false\n", NULL},
    {"copy_rename_fallback", wrapper_edge, "max_buffered_transfer_byte = 1024\n",
     "max_buffered_transfer_byte"},
    {"copy_rename_fallback", wrapper_edge, "max_buffered_transfer_bytes = 1024\n", NULL},
    {"hide", wrapper_edge,
     "[[ovstorage.layers.subject.rule]]\naddress = \"file:///srv/data/\"\n",
     "rule"},
    {"hide", wrapper_edge,
     "[[ovstorage.layers.subject.rules]]\naddress = \"file:///srv/data/\"\n",
     NULL},
    {"retry", wrapper_edge, "max_attempt = 3\n", "max_attempt"},
    {"retry", wrapper_edge, "max_attempts = 3\n", NULL},
    /* The router declares no key of its own. */
    {"router", "children = [\"file\"]\n", "childrens = [\"file\"]\n", "childrens"},
    {"router", "children = [\"file\"]\n", "", NULL},
};

int ovstorage_c_source_layer_config_keys_contract(const char *core_plugin,
                                                  const char *cache_plugin,
                                                  const char *http_plugin)
{
    OvStorage_Plugin *core = NULL;
    OvStorage_Plugin *cache = NULL;
    OvStorage_Plugin *http = NULL;
    OvStorage_Registry *registry = NULL;
    OvStorage_StackConfig *config = NULL;
    OvStorage_LayerHandle *root = NULL;
    OvStorage_Error error = {0};
    char toml[1024], expected[256];
    int result = 0;
    int written;
    size_t index;

    registry = ovstorage_registry_create();
    REQUIRE(registry != NULL, 1, "create registry");
    REQUIRE(ovstorage_load_plugin(core_plugin, false, &core, &error) == OvStorage_Status_Ok,
            2, "load core plugin");
    REQUIRE(ovstorage_registry_add_plugin(registry, core, &error) == OvStorage_Status_Ok,
            3, "register core plugin");
    REQUIRE(ovstorage_load_plugin(cache_plugin, false, &cache, &error) == OvStorage_Status_Ok,
            4, "load cache plugin");
    REQUIRE(ovstorage_registry_add_plugin(registry, cache, &error) == OvStorage_Status_Ok,
            5, "register cache plugin");
    REQUIRE(ovstorage_load_plugin(http_plugin, false, &http, &error) == OvStorage_Status_Ok,
            6, "load http plugin");
    REQUIRE(ovstorage_registry_add_plugin(registry, http, &error) == OvStorage_Status_Ok,
            7, "register http plugin");

    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        const LayerKeyCase *entry = &cases[index];
        int base = ((int)index + 1) * 10;
        OvStorage_Status status;

        /* The key under test follows the structural key, and the file
         * layer's table follows both, so an array-of-tables setting closes
         * the subject's table without swallowing a later key. */
        written = snprintf(toml, sizeof(toml),
                           "[ovstorage]\nroot = \"subject\"\n"
                           "[ovstorage.layers.subject]\nkind = \"%s\"\n%s%s"
                           "[ovstorage.layers.file]\nkind = \"file\"\n",
                           entry->kind, entry->edge, entry->setting);
        REQUIRE(written >= 0 && (size_t)written < sizeof(toml), base, "format TOML");
        ovstorage_error_clear(&error);
        REQUIRE(ovstorage_stack_config_from_toml_str(toml, &config, &error) ==
                    OvStorage_Status_Ok,
                base + 1, "parse the stack TOML");
        status = ovstorage_stack_build_from_config(config, registry, NULL, &root, &error);
        ovstorage_stack_config_destroy(config);
        config = NULL;
        if (entry->refused == NULL) {
            if (status != OvStorage_Status_Ok || root == NULL) {
                fprintf(stderr, "kind %s with `%s`:\n", entry->kind, entry->setting);
            }
            REQUIRE(status == OvStorage_Status_Ok && root != NULL, base + 2,
                    "a declared key must build");
            ovstorage_layer_handle_destroy(root);
            root = NULL;
            continue;
        }
        written = snprintf(expected, sizeof(expected),
                           "layer `subject` (kind `%s`) sets unknown config key `%s`",
                           entry->kind, entry->refused);
        REQUIRE(written >= 0 && (size_t)written < sizeof(expected), base + 3,
                "format the expected refusal");
        if (status == OvStorage_Status_Ok) {
            fprintf(stderr, "kind %s built with the undeclared `%s`\n", entry->kind,
                    entry->refused);
        }
        REQUIRE(status == OvStorage_Status_InvalidArgument && root == NULL, base + 4,
                "an undeclared key must fail the build with InvalidArgument");
        REQUIRE(error.code == OvStorage_Status_InvalidArgument && error.message != NULL &&
                    strcmp(error.message, expected) == 0,
                base + 5, "the refusal must name the layer, its kind and the key");
    }

cleanup:
    if (result != 0 && error.message != NULL) fprintf(stderr, "%s\n", error.message);
    ovstorage_layer_handle_destroy(root);
    ovstorage_stack_config_destroy(config);
    ovstorage_registry_destroy(registry);
    ovstorage_plugin_destroy(http);
    ovstorage_plugin_destroy(cache);
    ovstorage_plugin_destroy(core);
    ovstorage_error_clear(&error);
    return result;
}
