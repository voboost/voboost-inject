#include <stddef.h>

extern "C" void *vbc_host_resolve(const char *, const char *);

namespace {
using Callback = void (*)();

// QNX Kanzi takes GNU std::function<void()> by invisible reference on AArch64.
// The stored callback is inline, so copy and destruction need no allocator.
struct TaskData {
    Callback callback;
    void *reserved;
};

struct Task {
    TaskData data;
    bool (*manage)(TaskData *, const TaskData *, int);
    void (*invoke)(const TaskData *);
};

static_assert(sizeof(TaskData) == 16 && sizeof(Task) == 32);
static_assert(offsetof(Task, manage) == 16 && offsetof(Task, invoke) == 24);

bool manage(TaskData *destination, const TaskData *source, int operation) {
    constexpr int clone = 2;
    if (operation == clone) {
        *destination = *source;
    }
    return false;
}

void invoke(const TaskData *data) {
    data->callback();
}

void *resolve_ready(void **slot, const char *library, const char *symbol) {
    void *value = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (!value) {
        value = vbc_host_resolve(library, symbol);
        if (value) {
            void *expected = nullptr;
            if (!__atomic_compare_exchange_n(slot, &expected, value, false,
                                             __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                value = expected;
            }
        }
    }
    return value;
}
}

extern "C" int vbc_submit_ui_task(Callback callback) noexcept {
    using GetDomain = void *(*)();
    using GetDispatcher = void *(*)(const void *);
    using Submit = void (*)(void *, Task *);
    constexpr char library[] = "/lib64/libkzcoreui.so";
    if (!callback) {
        return 0;
    }
    static void *domain_symbol, *dispatcher_symbol, *submit_symbol;
    const auto get_domain = reinterpret_cast<GetDomain>(resolve_ready(
                                                            &domain_symbol, nullptr, "_Z20getApplicationDomainv"));
    const auto get_dispatcher = reinterpret_cast<GetDispatcher>(resolve_ready(
                                                                    &dispatcher_symbol, library, "_ZNK5kanzi6Domain17getTaskDispatcherEv"));
    const auto submit = reinterpret_cast<Submit>(resolve_ready(
                                                     &submit_symbol, library, "_ZN5kanzi18TaskDispatcherBase6submitESt8functionIFvvEE"));
    if (!get_domain || !get_dispatcher || !submit) {
        return -2;
    }

    try {
        const void *domain = get_domain();
        if (!domain) {
            return -3;
        }
        void *queue = get_dispatcher(domain);
        if (!queue) {
            return -4;
        }
        Task task{{callback, nullptr}, manage, invoke};
        submit(queue, &task);
        return 1;
    } catch (...) {
        return -1;
    }
}

extern "C" int vbc_controller_scene_wanted(void);
extern "C" void vbc_controller_scene_root(void *object, void *owner);
// The stock display of every theme root built while the scene is wanted.
extern "C" void vbc_controller_stock_display(int display);
// The owning UI frame of the implant, published by preload.cpp.
extern "C" int vbc_ui_frame_scope_enter(void);
extern "C" void vbc_ui_frame_scope_leave(int scope);

namespace {
constexpr char kanzi_library[]   = "/lib64/libkzcoreui.so";
constexpr char themmgr_library[] = "/lib64/libappthemmgr.so.0.1";
// The asm label needs a string literal: the OEM mangled name of the interposed entry.
#define VBC_KANZI_INSTANTIATE                                                                        \
    "_Z28kzuPrefabTemplateInstantiatePN5kanzi14PrefabTemplateEN5boost17basic_string_viewIcSt11char_traitsIcEEE"
constexpr char instantiate_name[] = VBC_KANZI_INSTANTIATE;
constexpr char   gettheme_name[] = "_ZN10Appthemmgr8getThemeEPv";
// Appthemmgr::getTheme copies this many bytes of the OEM display-theme record.
constexpr size_t theme_record = 196;

// One built root is delivered at a time: agent code may make Kanzi instantiate
// nested prefabs, which must not re-enter the delivery.
unsigned delivering;
} // namespace

// The interposer is exported under the OEM name and must keep external linkage:
// its parameter and result types therefore live in a named namespace.
namespace vbc {
// boost::basic_string_view<char>: data and length in registers.
struct KanziStringView {
    const char *data;
    size_t      size;
};

// kanzi::NodeSharedPtr. The nontrivial destructor forces the AArch64 indirect
// result (x8) that the OEM Point expects from kzuPrefabTemplateInstantiate.
struct KanziShared {
    void *object;
    void *owner;
    ~KanziShared() {}
};
static_assert(sizeof(KanziShared) == 2 * sizeof(void *));
} // namespace vbc

// Read-only stock selector of the Point process, the same record its own
// dataPrepare() reads: display 1 is the raised Minimalist and display 4 the
// lowered one, both the user's single selected theme. The controller keeps the
// applied Minimalist row across display 4 from the same selector. The OEM call
// may raise, so it runs inside its own try block; -1 when unreadable.
extern "C" int vbc_kanzi_stock_display() noexcept {
    using GetTheme = void (*)(void *);
    static void *symbol;
    const auto get_theme =
        reinterpret_cast<GetTheme>(resolve_ready(&symbol, themmgr_library, gettheme_name));
    if (!get_theme) {
        return -1;
    }
    try {
        alignas(alignof(void *)) unsigned char record[theme_record];
        get_theme(record);
        int id = -1;
        __builtin_memcpy(&id, record, sizeof(id));
        return id;
    } catch (...) {
        return -1;
    }
}

// OEM interposer. The stock Point builds every theme root through this entry and
// attaches the root only afterwards, so a root handed over here reaches the
// agent before its first frame. The stock tree is returned untouched unless the
// Minimalist agent is enabled in the accepted plan and the stock display is 1.
// The interposer is reached only through the dynamic symbol table.
__attribute__((used)) vbc::KanziShared vbc_kanzi_instantiate(void *prefab, vbc::KanziStringView name)
    __asm__ (VBC_KANZI_INSTANTIATE);
__attribute__((used)) vbc::KanziShared vbc_kanzi_instantiate(void *prefab,
                                                            vbc::KanziStringView name) {
    using Original = vbc::KanziShared (*)(void *, vbc::KanziStringView);
    static Original original = nullptr;
    if (!original) {
        original = reinterpret_cast<Original>(vbc_host_resolve(kanzi_library, instantiate_name));
    }
    if (!original ||
        reinterpret_cast<void *>(original) == reinterpret_cast<void *>(vbc_kanzi_instantiate)) {
        // Kanzi returns an empty NodeSharedPtr for a missing prefab.
        return {};
    }
    vbc::KanziShared result = original(prefab, name);
    if (!result.object || !result.owner || __atomic_exchange_n(&delivering, 1, __ATOMIC_ACQ_REL)) {
        return result;
    }
    if (vbc_controller_scene_wanted()) {
        // The stock display of every built root is published first: a scene kept
        // applied through the lowered Minimalist (4) must not survive another theme.
        const int display = vbc_kanzi_stock_display();
        vbc_controller_stock_display(display);
        if (display == 1) {
            const int scope = vbc_ui_frame_scope_enter();
            if (scope) {
                vbc_controller_scene_root(result.object, result.owner);
                vbc_ui_frame_scope_leave(scope);
            }
        }
    }
    __atomic_store_n(&delivering, 0, __ATOMIC_RELEASE);
    return result;
}
