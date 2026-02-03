import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;  // Changed this import!
import burp.api.montoya.http.message.responses.HttpResponse;

import javax.swing.*;
import java.awt.*;
import java.util.*;
import java.util.List;

public class Extension implements BurpExtension {

    private MontoyaApi api;

    // Headers we want to detect
    private static final String[] SENSITIVE_HEADERS = {
            // Core server identification
            "Server",
            "X-Powered-By",

            // ASP.NET / Microsoft specific
            "X-AspNet-Version",
            "X-AspNetMvc-Version",
            "X-OWA-Version",

            // PHP specific
            "X-PHP-Version",

            // CMS / Framework specific
            "X-Generator",
            "X-Drupal-Cache",
            "X-Drupal-Dynamic-Cache",

            // Cache / CDN (but origin-revealing)
            "X-Varnish",
            "X-Served-By",
            "X-Backend-Server",

            // Runtime / Performance
            "X-Runtime",
            "X-Version",
            "X-Framework",

            // Development / Debug headers
            "X-SourceFiles",
            "X-SourceMap",

            // Misc identifying headers
            "X-Mod-Pagespeed",
            "X-Page-Speed",
            "X-Turbo-Charged-By",
            "X-Redirect-By",
            "X-Pingback"
    };

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName("Header Leaks Scanner");
        api.logging().logToOutput("Header Leaks Scanner loaded successfully!");
        api.userInterface().registerSuiteTab("Header Leaks", createUI());
    }

    private Component createUI() {
        JPanel mainPanel = new JPanel(new BorderLayout(10, 10));
        mainPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel topPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JButton scanButton = new JButton("Scan Proxy History");
        JLabel statusLabel = new JLabel("Ready");

        topPanel.add(scanButton);
        topPanel.add(statusLabel);

        JTextArea resultsArea = new JTextArea();
        resultsArea.setEditable(false);
        resultsArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        JScrollPane scrollPane = new JScrollPane(resultsArea);

        scanButton.addActionListener(e -> {
            statusLabel.setText("Scanning...");
            resultsArea.setText("");
            scanButton.setEnabled(false);

            new Thread(() -> {
                Map<String, HostInfo> results = scanProxyHistory();

                SwingUtilities.invokeLater(() -> {
                    displayResults(resultsArea, results);
                    statusLabel.setText("Scan complete - Found " + results.size() + " hosts");
                    scanButton.setEnabled(true);
                });
            }).start();
        });

        mainPanel.add(topPanel, BorderLayout.NORTH);
        mainPanel.add(scrollPane, BorderLayout.CENTER);

        return mainPanel;
    }

    private Map<String, HostInfo> scanProxyHistory() {
        Map<String, HostInfo> hostsWithLeaks = new LinkedHashMap<>();

        api.logging().logToOutput("Starting proxy history scan...");

        // Changed type here!
        List<ProxyHttpRequestResponse> proxyHistory = api.proxy().history();
        api.logging().logToOutput("Found " + proxyHistory.size() + " items in proxy history");

        for (ProxyHttpRequestResponse item : proxyHistory) {  // Changed type here too!
            if (!item.hasResponse()) {
                continue;
            }

            String host = item.request().httpService().host();
            HttpResponse response = item.response();

            String protocol = item.request().httpService().secure() ? "https://" : "http://";
            String url = protocol + host + item.request().path();
            String method = item.request().method();

            Set<String> foundHeaders = new LinkedHashSet<>();
            for (String sensitiveHeader : SENSITIVE_HEADERS) {
                if (response.hasHeader(sensitiveHeader)) {
                    String headerValue = response.headerValue(sensitiveHeader);
                    foundHeaders.add(sensitiveHeader + ": " + headerValue);

                    api.logging().logToOutput("Found on " + host + " -> " + sensitiveHeader + ": " + headerValue);
                }
            }

            if (!foundHeaders.isEmpty()) {
                if (!hostsWithLeaks.containsKey(host)) {
                    hostsWithLeaks.put(host, new HostInfo(url, method, foundHeaders));
                } else {
                    hostsWithLeaks.get(host).headers.addAll(foundHeaders);
                }
            }
        }

        return hostsWithLeaks;
    }

    private void displayResults(JTextArea resultsArea, Map<String, HostInfo> results) {
        StringBuilder sb = new StringBuilder();

        if (results.isEmpty()) {
            sb.append("No sensitive headers found in proxy history.\n\n");
            sb.append("Tip: Browse some websites through Burp's proxy first, then scan again.\n");
        } else {
            for (Map.Entry<String, HostInfo> entry : results.entrySet()) {
                HostInfo info = entry.getValue();

                sb.append(info.url).append(" [").append(info.method).append("]\n");

                for (String header : info.headers) {
                    sb.append(header).append("\n");
                }

                sb.append("\n");
            }

            sb.append("─────────────────────────────────────────────────────────────────────\n");
            sb.append("Total: ").append(results.size()).append(" unique hosts with information disclosure\n");
        }

        resultsArea.setText(sb.toString());
    }

    private static class HostInfo {
        String url;
        String method;
        Set<String> headers;

        HostInfo(String url, String method, Set<String> headers) {
            this.url = url;
            this.method = method;
            this.headers = headers;
        }
    }
}