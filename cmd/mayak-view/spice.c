//go:build desktop && cgo

#include <spice-client.h>
#include "_cgo_export.h"

static GMainLoop *loop;
static SpiceChannel *display, *main_channel, *inputs;
static gboolean interactive, inputs_ready;
static gboolean dirty, main_ready, display_ready;
static int result = 1;
static int requested_mode, active_mode;
static gint64 negotiation_deadline;
static gboolean positioned;
static int last_x, last_y, last_width, last_height;

static void stop(int reason) {
    result = reason;
    g_main_loop_quit(loop);
}

// Wait for MAIN to confirm the requested mode before exposing the screen.
// In auto mode spice-gtk prefers client coordinates when available.
static gboolean mouse_ready(void) {
    int mode = 0;
    g_object_get(main_channel, "mouse-mode", &mode, NULL);
    if (requested_mode && mode != requested_mode) {
        gint64 now = g_get_monotonic_time();
        if (active_mode || (negotiation_deadline && now >= negotiation_deadline)) {
            g_printerr("SPICE: requested mouse mode unavailable or lost\n");
            stop(6);
        } else if (!negotiation_deadline) {
            negotiation_deadline = now + 5 * G_TIME_SPAN_SECOND;
            spice_main_channel_request_mouse_mode(SPICE_MAIN_CHANNEL(main_channel), requested_mode);
        }
        return FALSE;
    }
    if (mode != SPICE_MOUSE_MODE_CLIENT && mode != SPICE_MOUSE_MODE_SERVER)
        return FALSE;
    if (mode != active_mode) {
        active_mode = mode;
        positioned = FALSE;
        g_printerr("SPICE mouse: %s\n", mode == SPICE_MOUSE_MODE_CLIENT ? "absolute" : "relative");
    }
    return TRUE;
}

static void event(SpiceChannel *channel, SpiceChannelEvent ev, gpointer unused) {
    if (ev == SPICE_CHANNEL_OPENED) {
        if (channel == display)
            display_ready = TRUE;
        else if (channel == inputs)
            inputs_ready = TRUE;
        else
            main_ready = TRUE;
    } else if (ev == SPICE_CHANNEL_CLOSED || ev >= SPICE_CHANNEL_ERROR_CONNECT ||
               ev == SPICE_CHANNEL_SWITCHING) {
        stop(ev);
    }
}

static void invalidate(SpiceChannel *c, int x, int y, int w, int h, gpointer unused) {
    dirty = TRUE;
}

static void mark(SpiceChannel *c, int marked, gpointer unused) {
    dirty = marked != 0;
}

static void created(SpiceSession *session, SpiceChannel *channel, gpointer unused) {
    int id = -1;
    g_object_get(channel, "channel-id", &id, NULL);
    if (id != 0)
        return;
    if (SPICE_IS_MAIN_CHANNEL(channel)) {
        main_channel = g_object_ref(channel);
        g_signal_connect(channel, "channel-event", G_CALLBACK(event), NULL);
    } else if (interactive && SPICE_IS_INPUTS_CHANNEL(channel) && !inputs) {
        inputs = g_object_ref(channel);
        g_signal_connect(channel, "channel-event", G_CALLBACK(event), NULL);
        if (!spice_channel_connect(channel))
            stop(5);
    } else if (SPICE_IS_DISPLAY_CHANNEL(channel) && !display) {
        display = g_object_ref(channel);
        g_signal_connect(channel, "channel-event", G_CALLBACK(event), NULL);
        g_signal_connect(channel, "display-invalidate", G_CALLBACK(invalidate), NULL);
        g_signal_connect(channel, "display-mark", G_CALLBACK(mark), NULL);
        if (!spice_channel_connect(channel))
            stop(2);
    }
}

static void destroyed(SpiceSession *session, SpiceChannel *channel, gpointer unused) {
    if (channel == display || channel == inputs || SPICE_IS_MAIN_CHANNEL(channel))
        stop(3);
}

// All input dispatch runs on the GLib main context owning the channels.
static gboolean process_input(gpointer unused) {
    static int buttons;
    SpiceDisplayPrimary p = {0};
    if (!inputs_ready || !main_ready || !display_ready ||
        !spice_display_channel_get_primary(display, 0, &p))
        return G_SOURCE_CONTINUE;
    if (!mouse_ready())
        return G_SOURCE_CONTINUE;
    if (p.width != last_width || p.height != last_height) {
        last_width = p.width;
        last_height = p.height;
        positioned = FALSE;
    }
    SpiceInputsChannel *ch = SPICE_INPUTS_CHANNEL(inputs);
    MayakInput e;
    for (int i = 0; i < 64 && nextInput(&e); ++i) {
        if (e.kind == MAYAK_KEY) {
            if (e.down)
                spice_inputs_channel_key_press(ch, e.code);
            else
                spice_inputs_channel_key_release(ch, e.code);
            continue;
        }
        int x = coordinate(e.x, p.width);
        int y = coordinate(e.y, p.height);
        if (active_mode == SPICE_MOUSE_MODE_CLIENT)
            spice_inputs_channel_position(ch, x, y, 0, buttons);
        else if (positioned && (x != last_x || y != last_y))
            spice_inputs_channel_motion(ch, x - last_x, y - last_y, buttons);
        last_x = x;
        last_y = y;
        positioned = TRUE;
        if (e.kind == MAYAK_MOVE)
            continue;
        int mask = 1 << (e.code - 1);
        if (e.down || e.kind == MAYAK_WHEEL) {
            buttons |= mask;
            spice_inputs_channel_button_press(ch, e.code, buttons);
        }
        if (!e.down) {
            buttons &= ~mask;
            spice_inputs_channel_button_release(ch, e.code, buttons);
        }
    }
    return G_SOURCE_CONTINUE;
}

static gboolean tick(gpointer unused) {
    SpiceDisplayPrimary p = {0};
    if (!dirty || (interactive && !active_mode) || !main_ready || !display_ready || !display ||
        !spice_display_channel_get_primary(display, 0, &p))
        return G_SOURCE_CONTINUE;
    if ((p.format != SPICE_SURFACE_FMT_32_xRGB && p.format != SPICE_SURFACE_FMT_32_ARGB) ||
        !publish(p.data, p.width, p.height, p.stride))
        stop(4);
    dirty = FALSE;
    return G_SOURCE_CONTINUE;
}

int run_spice(char *host, char *port, char *ca, char *ticket, int control, int requested) {
    requested_mode = requested;
    interactive = control;
    loop = g_main_loop_new(NULL, FALSE);
    SpiceSession *session = spice_session_new();
    const char *secure[] = {"all", NULL};
    g_object_set(session, "host", host, "tls-port", port, "ca-file", ca,
                 "verify", SPICE_SESSION_VERIFY_HOSTNAME, "secure-channels", secure,
                 "password", ticket, "read-only", !interactive, "enable-audio", FALSE,
                 "enable-usbredir", FALSE, NULL);
    g_signal_connect(session, "channel-new", G_CALLBACK(created), NULL);
    g_signal_connect(session, "channel-destroy", G_CALLBACK(destroyed), NULL);
    guint timer = g_timeout_add(100, tick, NULL);
    guint input_timer = interactive ? g_timeout_add(12, process_input, NULL) : 0;
    if (spice_session_connect(session))
        g_main_loop_run(loop);
    int status = result;
    if (input_timer)
        g_source_remove(input_timer);
    g_source_remove(timer);
    spice_session_disconnect(session);
    g_clear_object(&inputs);
    g_clear_object(&main_channel);
    g_clear_object(&display);
    g_object_unref(session);
    g_main_loop_unref(loop);
    return status;
}
