package com.insiderthreat;

/**
 * ActivityData
 * ─────────────────────────────────────────────────────────────
 * Plain-Old-Java-Object (POJO) representing one telemetry
 * snapshot received from the Python endpoint agent.
 *
 * Field names exactly match the JSON keys sent by agent.py
 * so Gson can deserialise automatically without any mapping.
 * ─────────────────────────────────────────────────────────────
 */
public class ActivityData {

    // These field names MUST match the JSON keys from agent.py
    public String active_window  = "";
    public String current_url    = "";
    public long   bytes_sent     = 0L;
    public long   bytes_received = 0L;
    public String timestamp      = "";
    public String user           = "";   // OS account, sent by the agent
    public String host           = "";   // machine name, sent by the agent

    // Frame type: "activity" (default), "usb_insert", "usb_remove", "usb_copy"
    public String event_type     = "activity";
    public String drive          = "";   // e.g. "E:"
    public String file_name      = "";   // file copied to / from removable media
    public String file_path      = "";
    public long   file_size      = 0L;

    /** No-arg constructor required by Gson. */
    public ActivityData() {}

    @Override
    public String toString() {
        return String.format(
            "ActivityData{type='%s', user='%s', host='%s', window='%s', url='%s', "
          + "file='%s', sent=%d, recv=%d, ts='%s'}",
            event_type, user, host, active_window, current_url, file_name,
            bytes_sent, bytes_received, timestamp
        );
    }
}
