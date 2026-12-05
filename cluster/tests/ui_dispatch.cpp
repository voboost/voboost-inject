#include <cassert>
#include <cstring>
#include "../service/ui_dispatch.cpp"
#include "ui_frame_state.h"

using vbc::KanziShared;
using vbc::KanziStringView;

namespace {
bool symbols_ready, domain_ready;
int domain, delivered;
Task pending{};
VbcUiFrameState state{};
void *get_domain() {
    return domain_ready ? &domain : nullptr;
}
void *get_dispatcher(const void *value) {
    assert(value == &domain);
    return &domain;
}
void submit(void *queue, Task *task) {
    assert(queue == &domain);
    task->manage(&pending.data, &task->data, 2);
    pending.manage = task->manage;
    pending.invoke = task->invoke;
}
void callback() {
    assert(state.enter_dispatched(42));
    ++delivered;
    state.leave(42, false);
}

// OEM side of the theme-root build: kzuPrefabTemplateInstantiate and the stock
// Appthemmgr::getTheme record of this Point process.
int           prefab, node, owner;
int           original_calls, theme_calls, scene_calls, scopes_entered, scopes_left;
int           published, publish_calls;
unsigned      display_theme = 1;
bool          theme_raises, wanted, foreign_thread, nest;
int           last_scope;
KanziShared   oem_result{&node, &owner};

KanziShared oem_instantiate(void *prefab_template, KanziStringView name) {
    assert(prefab_template == &prefab && name.size == 5 && !std::memcmp(name.data, "point", 5));
    ++original_calls;
    return oem_result;
}

void oem_gettheme(void *output) {
    assert(reinterpret_cast<uintptr_t>(output) % alignof(void *) == 0);
    ++theme_calls;
    if (theme_raises) {
        throw 1;
    }
    std::memset(output, 0, theme_record);
    std::memcpy(output, &display_theme, sizeof(display_theme));
}

int scene_wanted() {
    return wanted;
}

void nested() {
    // Agent code making Kanzi instantiate one more prefab must not deliver again.
    nest = false;
    const auto inner = vbc_kanzi_instantiate(&prefab, {"point", 5});
    assert(inner.object == &node && inner.owner == &owner);
}

void scene_root(void *object, void *control) {
    assert(object == &node && control == &owner);
    assert(state.ready(42) && scopes_entered == scopes_left + 1);
    ++scene_calls;
    if (nest) {
        nested();
    }
}

// The controller learns the stock display of every built root before any delivery.
void stock_display(int display) {
    assert(scene_calls <= publish_calls);
    published = display;
    ++publish_calls;
}

int scope_enter() {
    if (foreign_thread) {
        // Another thread owns the Kanzi UI: enter() refuses without publishing it.
        return 0;
    }
    const bool previous = state.ready(42);
    assert(state.enter(42));
    ++scopes_entered;
    last_scope = previous ? 2 : 1;
    return last_scope;
}

void scope_leave(int scope) {
    assert(scope == last_scope && scope >= 1);
    state.leave(42, scope == 2);
    ++scopes_left;
}

KanziShared build() {
    return vbc_kanzi_instantiate(&prefab, {"point", 5});
}
} // namespace
extern "C" void *vbc_host_resolve(const char *library, const char *symbol) {
    if (!symbols_ready) {
        return nullptr;
    }
    if (!std::strcmp(symbol, "_Z20getApplicationDomainv")) {
        return (void *)get_domain;
    }
    if (!std::strcmp(symbol, "_ZNK5kanzi6Domain17getTaskDispatcherEv")) {
        return (void *)get_dispatcher;
    }
    if (!std::strcmp(symbol, "_ZN5kanzi18TaskDispatcherBase6submitESt8functionIFvvEE")) {
        return (void *)submit;
    }
    if (!std::strcmp(symbol, instantiate_name)) {
        assert(library && !std::strcmp(library, kanzi_library));
        return (void *)oem_instantiate;
    }
    if (!std::strcmp(symbol, gettheme_name)) {
        assert(library && !std::strcmp(library, themmgr_library));
        return (void *)oem_gettheme;
    }
    return nullptr;
}
extern "C" int vbc_controller_scene_wanted(void) {
    return scene_wanted();
}
extern "C" void vbc_controller_scene_root(void *object, void *control) {
    scene_root(object, control);
}
extern "C" void vbc_controller_stock_display(int display) {
    stock_display(display);
}
extern "C" int vbc_ui_frame_scope_enter(void) {
    return scope_enter();
}
extern "C" void vbc_ui_frame_scope_leave(int scope) {
    scope_leave(scope);
}
int main() {
    assert(vbc_submit_ui_task(nullptr) == 0);
    assert(vbc_submit_ui_task(callback) == -2);
    symbols_ready = true;
    assert(vbc_submit_ui_task(callback) == -3);
    domain_ready = true;
    assert(vbc_submit_ui_task(callback) == 1);
    assert(delivered == 0);
    assert(!state.ready(42));
    pending.invoke(&pending.data);
    assert(delivered == 1);
    assert(vbc_submit_ui_task(callback) == 1);
    pending.invoke(&pending.data);
    assert(delivered == 2);

    // Theme-root build: the OEM entry is missing until the Kanzi library resolves.
    symbols_ready = false;
    {
        const auto result = build();
        assert(!result.object && !result.owner && original_calls == 0);
    }
    symbols_ready = true;
    // Agent off: the stock tree is handed back and nothing of the agent runs.
    wanted = false;
    {
        const auto result = build();
        assert(result.object == &node && result.owner == &owner);
        assert(original_calls == 1 && scene_calls == 0 && theme_calls == 0 && scopes_entered == 0);
    }
    // Agent on, raised Minimalist (display 1): the root is delivered inside the
    // owning UI frame before the OEM attaches it.
    wanted = true;
    {
        const auto result = build();
        assert(result.object == &node && result.owner == &owner);
        assert(original_calls == 2 && theme_calls == 1 && scene_calls == 1);
        assert(scopes_entered == 1 && scopes_left == 1 && !state.ready(42));
    }
    // Lowered Minimalist (display 4): the hook is not invoked.
    display_theme = 4;
    {
        const auto result = build();
        assert(result.object == &node && result.owner == &owner);
        assert(original_calls == 3 && theme_calls == 2);
        assert(scene_calls == 1 && scopes_entered == 1);
    }
    // A theme record that raises refuses the delivery.
    display_theme = 1;
    theme_raises  = true;
    build();
    assert(original_calls == 4 && theme_calls == 3 && scene_calls == 1);
    theme_raises = false;
    // An empty OEM result carries no root.
    oem_result = {};
    build();
    assert(original_calls == 5 && theme_calls == 3 && scene_calls == 1);
    oem_result = {&node, &owner};
    // A thread that does not own the Kanzi UI delivers nothing.
    foreign_thread = true;
    build();
    assert(original_calls == 6 && scene_calls == 1 && scopes_left == 1);
    foreign_thread = false;
    // A nested Kanzi instantiation from agent code delivers nothing twice.
    nest = true;
    build();
    assert(original_calls == 8 && scene_calls == 2 && scopes_entered == 2 && scopes_left == 2);
    assert(!state.ready(42) && delivering == 0);
    // Inside an active UI frame the enclosing state is restored.
    assert(state.enter(42));
    build();
    assert(scene_calls == 3 && scopes_entered == 3 && scopes_left == 3 && last_scope == 2);
    assert(state.ready(42));
    state.leave(42, false);

    // The lowered Minimalist (display 4) is not delivered; the raised build that
    // follows is, so the scene settles after every panel movement. The stock
    // display of every built root is published before any delivery, and an
    // unreadable record refuses both.
    const int publishes = publish_calls;
    display_theme       = 4;
    build();
    assert(published == 4 && publish_calls == publishes + 1);
    assert(scene_calls == 3 && scopes_entered == 3);
    display_theme = 1;
    build();
    assert(published == 1 && publish_calls == publishes + 2);
    assert(scene_calls == 4 && scopes_entered == 4 && scopes_left == 4 && !state.ready(42));
    theme_raises = true;
    build();
    assert(published == -1 && publish_calls == publishes + 3);
    assert(scene_calls == 4 && scopes_entered == 4);
    theme_raises = false;
    // Another theme is published and delivered nowhere.
    display_theme = 2;
    build();
    assert(published == 2 && publish_calls == publishes + 4);
    assert(scene_calls == 4 && scopes_entered == 4);
}
