package com.insiderthreat;

import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * ProtocolSelfTest
 * ─────────────────────────────────────────────────────────────
 * Exercises module 2 (SocketServer) end to end in one JVM:
 * starts the listener, connects to it as an agent would, sends two
 * real JSON frames, and prints what the server parsed.
 *
 * No MySQL, no GUI, no Python needed.
 * ─────────────────────────────────────────────────────────────
 */
public class ProtocolSelfTest {

    public static void main(String[] args) throws Exception {
        System.out.println("Socket protocol self-test  —  " + java.time.LocalDateTime.now());
        System.out.println();

        List<ActivityData> received = Collections.synchronizedList(new ArrayList<>());
        SocketServer server = new SocketServer(received::add);
        server.start();
        Thread.sleep(900);

        String activity = "{\"event_type\":\"activity\",\"active_window\":\"Excel - payroll_march_2026.xlsx\","
            + "\"current_url\":\"\",\"bytes_sent\":8600000,\"bytes_received\":240000,"
            + "\"timestamp\":\"2026-12-06 12:10:25\",\"user\":\"priya\",\"host\":\"FIN-PC-07\"}";

        String usb = "{\"event_type\":\"usb_copy\",\"drive\":\"E:\",\"file_name\":\"customer_master.xlsx\","
            + "\"file_path\":\"E:\\\\customer_master.xlsx\",\"file_size\":8600000,"
            + "\"user\":\"priya\",\"host\":\"FIN-PC-07\",\"timestamp\":\"2026-12-06 12:10:25\"}";

        System.out.println("── sent 2 frames over TCP to 127.0.0.1:" + SocketServer.PORT);
        try (Socket s = new Socket("127.0.0.1", SocketServer.PORT);
             PrintWriter w = new PrintWriter(
                 new OutputStreamWriter(s.getOutputStream(), StandardCharsets.UTF_8))) {
            w.write(activity + "\n");
            w.write(usb + "\n");
            w.flush();
            Thread.sleep(900);
        }

        System.out.println("── parsed by SocketServer:");
        for (ActivityData d : received) {
            System.out.println("   " + d);
        }
        System.out.println();
        System.out.println("── result: " + received.size() + " / 2 frames parsed and handed to the engine");
        server.stop();
        Thread.sleep(200);
        System.out.println("Done.");
    }
}
