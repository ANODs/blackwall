package dev.blackwall;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.BaseAdapter;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.PopupMenu;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.text.Collator;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;

/**
 * The window: the switch, the applications, the servers, the settings.
 * It shows what the core reports and tells the core what the user chose;
 * it keeps no state of its own. Text is kept to names and numbers, the
 * explanations live in the settings.
 */
public class Main extends Activity implements Core.Listener {
    static final int BG = 0xFF0A0A0C, CARD = 0xFF16161A, LINE = 0xFF2A2A30, TEXT = 0xFFF2F2F2, DIM = 0xFF8E8E93,
            GREEN = 0xFF34C77B, AMBER = 0xFFE0A030, RED = 0xFFE5484D;
    private static final int CONNECT = 0, APPS = 1, SERVERS = 2, SETTINGS = 3;
    private static final String PRIVACY = "https://github.com/ANODs/blackwall/blob/main/docs/privacy.md";
    private static final int MATCH = ViewGroup.LayoutParams.MATCH_PARENT, WRAP = ViewGroup.LayoutParams.WRAP_CONTENT;

    private Core core;
    private FrameLayout content;
    private LinearLayout nav;
    /**
     * Which window this is: the simple one (a switch and nothing to choose,
     * how a new installation starts) or the full one with its tabs; not
     * known until the core's first state.
     */
    private static final int UNKNOWN = 0, SIMPLE = 1, FULL = 2;
    private int mode = UNKNOWN;
    /** the simple mode: connect once the subscription just added has servers */
    private boolean pendingConnect;
    /** opened by a link before the mode was known */
    private boolean linkOpened;
    private View serverChip;
    private final ImageView[] tabs = new ImageView[4];
    private int screen = -1;
    /** the settings' "Advanced" unfolded */
    private boolean advanced;
    private float density;

    private PowerButton power;
    private TextView timer, guard, serverCc, serverName, serverPing, down, up;
    private ServerAdapter servers;
    private AppAdapter apps;
    /** Installed applications, read once per process. */
    private static List<AppInfo> installed;

    // ------------------------------------------------------------ frame

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        density = getResources().getDisplayMetrics().density;
        core = Core.get(this);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        content = new FrameLayout(this);
        root.addView(content, new LinearLayout.LayoutParams(MATCH, 0, 1));
        nav = new LinearLayout(this);
        int[] kinds = {Glyph.POWER, Glyph.APPS, Glyph.GLOBE, Glyph.SLIDERS};
        for (int i = 0; i < tabs.length; i++) {
            final int which = i;
            ImageView v = new ImageView(this);
            v.setScaleType(ImageView.ScaleType.CENTER);
            v.setTag(kinds[i]);
            v.setOnClickListener(x -> show(which));
            tabs[i] = v;
            nav.addView(v, new LinearLayout.LayoutParams(0, MATCH, 1));
        }
        root.addView(nav, new LinearLayout.LayoutParams(MATCH, dp(64)));

        // drawn edge to edge: the bars and the keyboard are padded for here
        if (Build.VERSION.SDK_INT >= 30) {
            getWindow().setDecorFitsSystemWindows(false);
            root.setOnApplyWindowInsetsListener((v, insets) -> {
                android.graphics.Insets s = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.ime());
                v.setPadding(s.left, s.top, s.right, s.bottom);
                return insets;
            });
        }
        setContentView(root);
        // the tabs come with the full mode, once the core said which it is
        if (core.state.has("simple")) mode = core.state.optBoolean("simple") ? SIMPLE : FULL;
        nav.setVisibility(mode == FULL ? View.VISIBLE : View.GONE);
        int first = saved == null ? CONNECT : saved.getInt("screen", CONNECT);
        show(mode != FULL && first != SETTINGS ? CONNECT : first);
        // not again when the system rebuilds the screen with the same intent
        if (saved == null) open(getIntent());
    }

    /** The app is on screen already and a link is opened (the activity is singleTask). */
    @Override
    protected void onNewIntent(Intent in) {
        super.onNewIntent(in);
        setIntent(in);
        open(in);
    }

    /**
     * A blackwall:// link the app was opened with: the subscription in it
     * is added the way a typed address is (an address that is already
     * there is downloaded again), and the servers are shown. Anything else
     * is ignored.
     */
    private void open(Intent in) {
        if (in == null || !Intent.ACTION_VIEW.equals(in.getAction()) || in.getData() == null) return;
        // taken from the recent apps list: the link was opened the first time
        if ((in.getFlags() & Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0) return;
        String url = Core.subscriptionOf(in.getDataString());
        if (url == null) return;
        add(url);
        if (mode == FULL) show(SERVERS);
        else if (mode == UNKNOWN) linkOpened = true;
    }

    /**
     * A subscription address or keys, as typed, pasted, scanned or opened.
     * In the simple mode nothing more is asked: the VPN comes up as soon as
     * there are servers.
     */
    private void add(String text) {
        if (mode != FULL) pendingConnect = true;
        core.send("add", "text", text);
    }

    /** The window follows the mode the core is in. */
    private void applyMode() {
        if (!core.state.has("simple")) return;
        int now = core.state.optBoolean("simple") ? SIMPLE : FULL;
        if (now == mode) return;
        mode = now;
        nav.setVisibility(now == FULL ? View.VISIBLE : View.GONE);
        int at = now == SIMPLE && screen != SETTINGS ? CONNECT : screen;
        screen = -1;
        show(at < 0 ? CONNECT : at);
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putInt("screen", screen);
    }

    @Override
    protected void onStart() {
        super.onStart();
        core.listen(this);
        applyMode();
        core.send("state");
        // the time connected ticks on screen; hidden, the core goes quiet
        core.send("watch", "on", true);
        refresh();
    }

    @Override
    protected void onStop() {
        core.send("watch", "on", false);
        core.unlisten(this);
        super.onStop();
    }

    @Override
    public void onBackPressed() {
        if (screen != CONNECT) show(CONNECT);
        else super.onBackPressed();
    }

    private void show(int which) {
        if (which == screen) return;
        screen = which;
        for (int i = 0; i < tabs.length; i++) {
            tabs[i].setImageDrawable(glyph((Integer) tabs[i].getTag(), i == which ? TEXT : DIM, 26));
        }
        content.removeAllViews();
        power = null;
        servers = null;
        apps = null;
        switch (which) {
            case CONNECT:
                content.addView(connectScreen());
                break;
            case APPS:
                content.addView(appsScreen());
                break;
            case SERVERS:
                content.addView(serversScreen());
                break;
            case SETTINGS:
                content.addView(settingsScreen());
                break;
        }
        refresh();
    }

    @Override
    public void onCore(String ev, JSONObject o) {
        switch (ev) {
            case "state":
                applyMode();
                if (linkOpened) {
                    linkOpened = false;
                    if (mode == FULL) {
                        pendingConnect = false;
                        show(SERVERS);
                    }
                }
                if (pendingConnect && mode == SIMPLE) {
                    JSONArray list = o.optJSONArray("servers");
                    if (list != null && list.length() > 0) {
                        pendingConnect = false;
                        if (!o.optBoolean("active") || o.optBoolean("standby")) startVpn();
                    }
                }
                refresh();
                break;
            case "status":
                if (o.optBoolean("failed")) toast(getString(R.string.n_start));
                refresh();
                break;
            case "note":
                note(o);
                break;
            case "clip":
                if (o.optBoolean("failed")) {
                    toast(getString(R.string.no_json));
                } else {
                    // links are secrets: the system's clipboard preview hides them
                    ClipData data = ClipData.newPlainText("BLACKWALL", o.optString("text"));
                    android.os.PersistableBundle extras = new android.os.PersistableBundle();
                    extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                    data.getDescription().setExtras(extras);
                    getSystemService(ClipboardManager.class).setPrimaryClip(data);
                    // Android 13 and later confirm the copy themselves
                    if (android.os.Build.VERSION.SDK_INT < 33) toast(getString(R.string.copied));
                }
                break;
        }
    }

    private void note(JSONObject o) {
        int n = o.optInt("n"), skipped = o.optInt("skipped");
        switch (o.optString("kind")) {
            case "added":
                toast(skipped > 0 ? getString(R.string.n_added_skipped, n, skipped) : getString(R.string.n_added, n));
                break;
            case "updated":
                toast(skipped > 0 ? getString(R.string.n_updated_skipped, n, skipped) : getString(R.string.n_updated, n));
                break;
            case "failed":
                pendingConnect = false;
                toast(getString(R.string.n_failed));
                break;
            case "empty":
                pendingConnect = false;
                toast(getString(R.string.n_empty));
                break;
        }
    }

    private void refresh() {
        if (power != null) refreshConnect();
        if (servers != null) servers.set(core.state);
        if (apps != null) apps.set(core.state);
    }

    // ------------------------------------------------------------ the switch

    private View connectScreen() {
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setGravity(Gravity.CENTER_HORIZONTAL);
        col.setPadding(dp(20), 0, dp(20), dp(8));

        col.addView(new View(this), new LinearLayout.LayoutParams(1, 0, 1));
        guard = label("", 14, DIM);
        guard.setGravity(Gravity.CENTER);
        col.addView(guard, new LinearLayout.LayoutParams(MATCH, dp(40)));
        power = new PowerButton(this);
        power.setOnClickListener(v -> toggle());
        col.addView(power, new LinearLayout.LayoutParams(dp(208), dp(208)));
        timer = label("", 16, DIM);
        timer.setTypeface(Typeface.MONOSPACE);
        timer.setGravity(Gravity.CENTER);
        col.addView(timer, new LinearLayout.LayoutParams(MATCH, dp(48)));

        LinearLayout chip = new LinearLayout(this);
        serverChip = chip;
        chip.setGravity(Gravity.CENTER_VERTICAL);
        chip.setPadding(dp(8), dp(8), dp(8), dp(8));
        // the simple mode has no servers to choose among
        if (mode == FULL) chip.setOnClickListener(v -> show(SERVERS));
        serverCc = badge();
        chip.addView(serverCc);
        serverName = label("", 17, TEXT);
        serverName.setSingleLine();
        serverName.setEllipsize(TextUtils.TruncateAt.END);
        serverName.setMaxWidth(dp(190));
        chip.addView(serverName, margins(WRAP, WRAP, 12, 0, 10, 0));
        serverPing = label("", 14, DIM);
        chip.addView(serverPing);
        if (mode == FULL) {
            ImageView go = new ImageView(this);
            go.setImageDrawable(glyph(Glyph.CHEVRON, DIM, 18));
            chip.addView(go, margins(WRAP, WRAP, 6, 0, 0, 0));
        }
        col.addView(chip, new LinearLayout.LayoutParams(WRAP, WRAP));
        col.addView(new View(this), new LinearLayout.LayoutParams(1, 0, 1));

        LinearLayout card = new LinearLayout(this);
        card.setBackground(round(CARD, 18));
        card.setPadding(dp(20), dp(18), dp(20), dp(18));
        down = rateCell(card, Glyph.DOWN);
        up = rateCell(card, Glyph.UP);
        col.addView(card, new LinearLayout.LayoutParams(MATCH, WRAP));
        if (mode != SIMPLE) return col;
        // no tabs: the settings are behind a mark in the corner
        FrameLayout frame = new FrameLayout(this);
        frame.addView(col, new FrameLayout.LayoutParams(MATCH, MATCH));
        frame.addView(button(Glyph.SLIDERS, DIM, v -> show(SETTINGS)), new FrameLayout.LayoutParams(dp(56), dp(56), Gravity.TOP | Gravity.END));
        return frame;
    }

    private TextView rateCell(LinearLayout card, int kind) {
        LinearLayout cell = new LinearLayout(this);
        cell.setGravity(Gravity.CENTER_VERTICAL);
        ImageView arrow = new ImageView(this);
        arrow.setImageDrawable(glyph(kind, kind == Glyph.DOWN ? TEXT : DIM, 18));
        cell.addView(arrow);
        TextView value = label("", 17, TEXT);
        value.setTypeface(Typeface.MONOSPACE);
        cell.addView(value, margins(WRAP, WRAP, 10, 0, 0, 0));
        card.addView(cell, new LinearLayout.LayoutParams(0, WRAP, 1));
        return value;
    }

    private void refreshConnect() {
        JSONObject st = core.status, s = core.state;
        boolean tun = st.optBoolean("up"), held = tun && st.optBoolean("standby");
        boolean wanted = s.optBoolean("active") && !s.optBoolean("standby");
        int look = tun && !held ? PowerButton.ON : wanted ? PowerButton.BUSY : held ? PowerButton.GUARD : PowerButton.OFF;
        // the simple mode is on only once a real request went through the
        // server it took; until then it is still choosing
        if (mode == SIMPLE && look == PowerButton.ON) {
            if (st.optBoolean("dead")) look = PowerButton.FAIL;
            else if (!st.optBoolean("checked")) look = PowerButton.BUSY;
        }
        power.setLook(look);
        guard.setText(look == PowerButton.GUARD ? getString(R.string.st_guard) : look == PowerButton.FAIL ? getString(R.string.st_dead) : "");

        long secs = core.upSince == 0 ? 0 : (SystemClock.elapsedRealtime() - core.upSince) / 1000;
        timer.setText(look == PowerButton.ON
                ? String.format(Locale.US, "%02d:%02d:%02d", secs / 3600, secs / 60 % 60, secs % 60) : "");

        // the server in use (a reserve one after a switch), else the one chosen
        JSONObject sv = core.server(look == PowerButton.ON ? st.optInt("server") : 0);
        // a group in use: where its server in use exits, once seen
        String exit = sv != null ? st.optString("exit") : "";
        if (sv == null && mode != SIMPLE) sv = core.server(s.optInt("current"));
        serverChip.setVisibility(sv == null ? View.INVISIBLE : View.VISIBLE);
        showBadge(serverCc, sv, exit);
        serverName.setText(sv == null ? "" : sv.optString("name"));
        serverPing.setText(sv == null || sv.isNull("ping") ? "" : sv.optInt("ping") + " ms");
        down.setText(rate(look == PowerButton.ON ? core.rateDown : 0));
        up.setText(rate(look == PowerButton.ON ? core.rateUp : 0));
    }

    private void toggle() {
        JSONObject s = core.state;
        if (s.optBoolean("active") && !s.optBoolean("standby")) {
            Tunnel.prefs(this).edit().putBoolean("on", false).apply();
            core.send("disconnect");
            return;
        }
        JSONArray list = s.optJSONArray("servers");
        if (list == null || list.length() == 0) {
            if (mode != FULL) {
                // what was just copied is what the user came with
                String link = clipLink();
                if (link != null) add(link);
                else addDialog();
                return;
            }
            show(SERVERS);
            addDialog();
            return;
        }
        startVpn();
    }

    private void startVpn() {
        // the system asks once whether this app may be a VPN
        Intent consent = VpnService.prepare(this);
        if (consent != null) startActivityForResult(consent, 1);
        else connect();
    }

    /** A subscription address or a key on the clipboard, or null. */
    private String clipLink() {
        try {
            ClipData clip = getSystemService(ClipboardManager.class).getPrimaryClip();
            if (clip == null || clip.getItemCount() == 0 || clip.getItemAt(0).getText() == null) return null;
            String text = clip.getItemAt(0).getText().toString().trim();
            return text.matches("(?is)^(https?|vless|vmess|trojan|ss|hysteria2|hy2|tuic|wireguard|wg)://.*") ? text : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (request == 1 && result == RESULT_OK) connect();
        if (request == 3 && result == RESULT_OK && data != null && data.getData() != null) {
            final android.net.Uri uri = data.getData();
            new Thread(() -> {
                final String text = Scanner.fromPicture(this, uri);
                runOnUiThread(() -> {
                    if (text == null) toast(getString(R.string.qr_none));
                    else scanned(text);
                });
            }, "qr").start();
        }
    }

    private void connect() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 2);
        }
        Tunnel.prefs(this).edit().putBoolean("on", true).apply();
        core.send("connect");
    }

    /** The subscription with this id in the latest state, or null. */
    private JSONObject subOf(int id) {
        JSONArray subs = core.state.optJSONArray("subs");
        for (int i = 0; subs != null && i < subs.length(); i++) {
            JSONObject s = subs.optJSONObject(i);
            if (s != null && s.optInt("id") == id) return s;
        }
        return null;
    }

    /** A server's country code; two dots when it is not known. */
    private static String country(JSONObject sv) {
        String cc = sv == null ? "" : sv.optString("cc");
        return cc.isEmpty() || cc.equals("??") ? "··" : cc;
    }

    /**
     * A server's badge: its country, with a dot when that is where it was
     * seen to exit; a bolt for a group, unless `exit` says where the group's
     * server in use exits.
     */
    private void showBadge(TextView t, JSONObject sv, String exit) {
        boolean group = sv != null && sv.optInt("group") > 0;
        if (group && exit.length() != 2) {
            bolt(t);
            return;
        }
        t.setCompoundDrawables(null, null, null, null);
        t.setPadding(0, 0, 0, 0);
        t.setText(group ? exit : country(sv));
        t.setBackground(badgeBack(group || sv != null && sv.optBoolean("seen")));
    }

    private void bolt(TextView t) {
        t.setText("");
        t.setCompoundDrawablesWithIntrinsicBounds(glyph(Glyph.BOLT, TEXT, 16), null, null, null);
        t.setPadding(dp(10), 0, 0, 0);
        t.setBackground(badgeBack(false));
    }

    /** The badge's tile; a dot in its corner marks a country seen at the exit. */
    private Drawable badgeBack(boolean seen) {
        if (!seen) return round(CARD, 8);
        GradientDrawable dot = new GradientDrawable();
        dot.setShape(GradientDrawable.OVAL);
        dot.setColor(GREEN);
        android.graphics.drawable.LayerDrawable l = new android.graphics.drawable.LayerDrawable(new Drawable[]{round(CARD, 8), dot});
        l.setLayerSize(1, dp(4), dp(4));
        l.setLayerGravity(1, Gravity.TOP | Gravity.END);
        l.setLayerInset(1, 0, dp(4), dp(4), 0);
        return l;
    }

    static String rate(double bytesPerSecond) {
        double bits = bytesPerSecond * 8;
        if (bits >= 1e6) return String.format(Locale.US, "%.1f Mbit/s", bits / 1e6);
        return String.format(Locale.US, "%.0f kbit/s", bits / 1e3);
    }

    // ------------------------------------------------------------ servers

    private View serversScreen() {
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        LinearLayout bar = new LinearLayout(this);
        bar.setGravity(Gravity.END | Gravity.CENTER_VERTICAL);
        bar.setPadding(dp(8), 0, dp(8), 0);
        bar.addView(button(Glyph.REFRESH, DIM, v -> {
            core.send("refresh");
            core.send("ping");
        }));
        bar.addView(button(Glyph.PLUS, TEXT, v -> addDialog()));
        col.addView(bar, new LinearLayout.LayoutParams(MATCH, dp(56)));
        ListView list = list();
        servers = new ServerAdapter();
        list.setAdapter(servers);
        col.addView(list, new LinearLayout.LayoutParams(MATCH, 0, 1));
        return col;
    }

    private void addDialog() {
        final EditText in = new EditText(this);
        in.setHint(R.string.add_hint);
        in.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS | android.text.InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        in.setMinLines(3);
        in.setMaxLines(8);
        in.setTextSize(15);
        in.setGravity(Gravity.TOP);
        // what was just copied, when it is what this field takes
        String copied = clipLink();
        if (copied != null) in.setText(copied);
        FrameLayout box = new FrameLayout(this);
        box.setPadding(dp(20), dp(12), dp(20), 0);
        box.addView(in);
        new AlertDialog.Builder(this)
                .setView(box)
                .setPositiveButton(R.string.add, (dlg, w) -> add(in.getText().toString()))
                .setNegativeButton(R.string.cancel, null)
                .setNeutralButton(R.string.qr, (dlg, w) -> qrChoice())
                .show();
    }

    // ------------------------------------------------------------ QR codes

    private void qrChoice() {
        String[] items = {getString(R.string.qr_camera), getString(R.string.qr_picture)};
        new AlertDialog.Builder(this)
                .setTitle(R.string.qr)
                .setItems(items, (d, which) -> {
                    if (which == 0) camera();
                    else startActivityForResult(new Intent(Intent.ACTION_GET_CONTENT).setType("image/*").addCategory(Intent.CATEGORY_OPENABLE), 3);
                })
                .show();
    }

    private void camera() {
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, 4);
            return;
        }
        new Scanner(this, this::scanned).show();
    }

    @Override
    public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        if (request == 4 && results.length > 0 && results[0] == PackageManager.PERMISSION_GRANTED) camera();
    }

    /** What a scan found: added as it is. */
    private void scanned(String text) {
        if (text == null) return;
        add(text);
    }

    private final class ServerAdapter extends BaseAdapter {
        /** null: "Fastest"; has "proto": a server; otherwise a subscription. */
        private final ArrayList<JSONObject> rows = new ArrayList<>();
        private int selected;

        void set(JSONObject state) {
            rows.clear();
            rows.add(null);
            selected = state.optInt("selected");
            JSONArray subs = state.optJSONArray("subs"), list = state.optJSONArray("servers");
            for (int i = 0; subs != null && i < subs.length(); i++) {
                JSONObject sub = subs.optJSONObject(i);
                rows.add(sub);
                for (int k = 0; list != null && k < list.length(); k++) {
                    JSONObject sv = list.optJSONObject(k);
                    if (sv.optInt("sub") == sub.optInt("id")) rows.add(sv);
                }
            }
            notifyDataSetChanged();
        }

        @Override
        public int getCount() {
            return rows.size();
        }

        @Override
        public Object getItem(int i) {
            return rows.get(i);
        }

        @Override
        public long getItemId(int i) {
            return i;
        }

        @Override
        public int getViewTypeCount() {
            return 2;
        }

        @Override
        public int getItemViewType(int i) {
            JSONObject o = rows.get(i);
            return o != null && !o.has("proto") ? 1 : 0;
        }

        @Override
        public View getView(int i, View old, ViewGroup parent) {
            final JSONObject o = rows.get(i);
            if (getItemViewType(i) == 1) return header(o, old);
            Holder h;
            if (old == null) {
                h = new Holder();
                LinearLayout row = row();
                h.cc = badge();
                row.addView(h.cc);
                LinearLayout names = new LinearLayout(Main.this);
                names.setOrientation(LinearLayout.VERTICAL);
                h.name = label("", 16, TEXT);
                h.name.setSingleLine();
                h.name.setEllipsize(TextUtils.TruncateAt.END);
                names.addView(h.name);
                h.proto = label("", 12, DIM);
                names.addView(h.proto);
                row.addView(names, margins(0, WRAP, 14, 0, 8, 0, 1));
                h.ping = label("", 14, DIM);
                h.ping.setTypeface(Typeface.MONOSPACE);
                row.addView(h.ping);
                h.check = new ImageView(Main.this);
                h.check.setImageDrawable(glyph(Glyph.CHECK, TEXT, 20));
                row.addView(h.check, margins(WRAP, WRAP, 10, 0, 0, 0));
                h.star = new ImageView(Main.this);
                h.star.setPadding(dp(12), dp(12), dp(4), dp(12));
                row.addView(h.star);
                row.setTag(h);
                old = row;
            }
            h = (Holder) old.getTag();
            if (o == null) {
                bolt(h.cc);
                h.name.setText(R.string.fastest);
                h.name.setAlpha(1);
                h.proto.setVisibility(View.GONE);
                h.ping.setText("");
                h.star.setVisibility(View.INVISIBLE);
                h.check.setVisibility(selected == 0 ? View.VISIBLE : View.GONE);
                old.setOnClickListener(v -> core.send("select", "id", 0));
                return old;
            }
            final int id = o.optInt("id");
            // a provider's "Auto": a bolt, and how many servers it chooses among
            int group = o.optInt("group");
            showBadge(h.cc, o, "");
            h.name.setText(o.optString("name"));
            h.name.setAlpha(o.optBoolean("ok") ? 1f : 0.4f);
            h.proto.setVisibility(View.VISIBLE);
            h.proto.setText(group > 0 ? "×" + group : o.optString("proto"));
            if (o.isNull("ping")) {
                h.ping.setText(o.optBoolean("pinging") ? "···" : "—");
                h.ping.setTextColor(DIM);
            } else {
                int ms = o.optInt("ping");
                h.ping.setText(ms + " ms");
                h.ping.setTextColor(ms < 100 ? GREEN : ms < 200 ? AMBER : RED);
            }
            h.check.setVisibility(selected == id ? View.VISIBLE : View.GONE);
            h.star.setVisibility(View.VISIBLE);
            boolean star = o.optBoolean("star");
            h.star.setImageDrawable(glyph(star ? Glyph.STAR_ON : Glyph.STAR, star ? TEXT : LINE, 20));
            h.star.setOnClickListener(v -> core.send("star", "id", id));
            old.setOnClickListener(v -> core.send("select", "id", id));
            // its link (a group's, one a line), its Xray JSON, and removal of
            // a key added by hand
            final JSONObject owner = subOf(o.optInt("sub"));
            final boolean byHand = owner != null && !owner.optBoolean("link");
            old.setOnLongClickListener(v -> {
                PopupMenu m = new PopupMenu(Main.this, v);
                m.getMenu().add(0, 1, 0, R.string.copy_link);
                m.getMenu().add(0, 2, 0, R.string.copy_json);
                if (byHand) m.getMenu().add(0, 3, 0, R.string.remove);
                m.setOnMenuItemClickListener(item -> {
                    switch (item.getItemId()) {
                        case 1:
                            core.send("clip", "key", "links", "id", id);
                            break;
                        case 2:
                            core.send("clip", "key", "json", "id", id);
                            break;
                        case 3:
                            core.send("dropserver", "id", id);
                            break;
                    }
                    return true;
                });
                m.show();
                return true;
            });
            return old;
        }

        /** A subscription: its name, what the provider says about it, and "⋯". */
        private View header(final JSONObject sub, View old) {
            LinearLayout box;
            if (old == null) {
                box = new LinearLayout(Main.this);
                box.setOrientation(LinearLayout.VERTICAL);
                box.setPadding(dp(20), dp(14), dp(8), 0);
                LinearLayout row = new LinearLayout(Main.this);
                row.setGravity(Gravity.CENTER_VERTICAL);
                row.addView(label("", 13, DIM), new LinearLayout.LayoutParams(0, WRAP, 1));
                ImageView more = new ImageView(Main.this);
                more.setImageDrawable(glyph(Glyph.MORE, DIM, 18));
                more.setPadding(dp(12), dp(8), dp(12), dp(8));
                row.addView(more);
                box.addView(row);
                TextView note = label("", 12, DIM);
                note.setAlpha(0.8f);
                note.setPadding(0, 0, dp(48), dp(4));
                box.addView(note);
            } else {
                box = (LinearLayout) old;
            }
            LinearLayout row = (LinearLayout) box.getChildAt(0);
            final String name = sub.optString("name").isEmpty() ? getString(R.string.keys) : sub.optString("name");
            TextView text = (TextView) row.getChildAt(0);
            text.setText(name);
            text.setTextColor(sub.optBoolean("failed") ? RED : DIM);
            TextView note = (TextView) box.getChildAt(1);
            String announce = sub.optString("announce");
            note.setText(announce);
            note.setVisibility(announce.isEmpty() ? View.GONE : View.VISIBLE);
            final int id = sub.optInt("id");
            final boolean link = sub.optBoolean("link");
            final String support = sub.optString("support");
            row.getChildAt(1).setOnClickListener(v -> {
                PopupMenu m = new PopupMenu(Main.this, v);
                if (link) m.getMenu().add(0, 1, 0, R.string.refresh);
                if (link) m.getMenu().add(0, 2, 0, R.string.copy_link);
                if (!support.isEmpty()) m.getMenu().add(0, 3, 0, R.string.support);
                m.getMenu().add(0, 4, 0, R.string.remove);
                m.setOnMenuItemClickListener(item -> {
                    switch (item.getItemId()) {
                        case 1:
                            core.send("refresh", "id", id);
                            break;
                        case 2:
                            core.send("clip", "key", "sub", "id", id);
                            break;
                        case 3:
                            try {
                                startActivity(new Intent(Intent.ACTION_VIEW, android.net.Uri.parse(support)));
                            } catch (Exception e) {
                                // no browser
                            }
                            break;
                        case 4:
                            new AlertDialog.Builder(Main.this)
                                    .setMessage(getString(R.string.remove_q, name))
                                    .setPositiveButton(R.string.remove, (dlg, w) -> core.send("remove", "id", id))
                                    .setNegativeButton(R.string.cancel, null)
                                    .show();
                            break;
                    }
                    return true;
                });
                m.show();
            });
            return box;
        }
    }

    private static final class Holder {
        TextView cc, name, proto, ping;
        ImageView check, star, icon;
    }

    // ------------------------------------------------------------ applications

    private static final class AppInfo {
        String pkg, name;
        Drawable icon;
    }

    private View appsScreen() {
        ListView list = list();
        apps = new AppAdapter();
        list.setAdapter(apps);
        if (installed == null) {
            new Thread(() -> {
                final List<AppInfo> found = readApps();
                runOnUiThread(() -> {
                    installed = found;
                    if (apps != null) apps.set(core.state);
                });
            }, "apps").start();
        }
        return list;
    }

    private List<AppInfo> readApps() {
        PackageManager pm = getPackageManager();
        Intent launch = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        ArrayList<AppInfo> found = new ArrayList<>();
        HashSet<String> seen = new HashSet<>();
        seen.add(getPackageName());
        for (ResolveInfo r : pm.queryIntentActivities(launch, 0)) {
            if (!seen.add(r.activityInfo.packageName)) continue;
            AppInfo a = new AppInfo();
            a.pkg = r.activityInfo.packageName;
            a.name = String.valueOf(r.activityInfo.applicationInfo.loadLabel(pm));
            a.icon = r.activityInfo.applicationInfo.loadIcon(pm);
            found.add(a);
        }
        final Collator order = Collator.getInstance();
        found.sort((x, y) -> order.compare(x.name, y.name));
        return found;
    }

    private final class AppAdapter extends BaseAdapter {
        private final ArrayList<AppInfo> rows = new ArrayList<>();
        private final HashMap<String, String> routes = new HashMap<>();
        /** left out of the VPN by the list of Russian applications */
        private final HashSet<String> outside = new HashSet<>();
        /** sites with their routes, in the order they were added */
        private final ArrayList<String[]> sites = new ArrayList<>();
        private boolean direct;

        void set(JSONObject state) {
            sites.clear();
            JSONArray ss = state.optJSONArray("sites");
            for (int i = 0; ss != null && i < ss.length(); i++) {
                JSONObject o = ss.optJSONObject(i);
                sites.add(new String[]{o.optString("name"), o.optString("route")});
            }
            routes.clear();
            JSONArray rules = state.optJSONArray("rules");
            for (int i = 0; rules != null && i < rules.length(); i++) {
                JSONObject r = rules.optJSONObject(i);
                routes.put(r.optString("app"), r.optString("route"));
            }
            outside.clear();
            JSONArray out = state.optJSONArray("outside");
            for (int i = 0; out != null && i < out.length(); i++) outside.add(out.optString(i));
            direct = state.optBoolean("direct");
            // applications with a rule of their own come first
            rows.clear();
            if (installed != null) {
                for (AppInfo a : installed) if (routes.containsKey(a.pkg)) rows.add(a);
                for (AppInfo a : installed) if (!routes.containsKey(a.pkg)) rows.add(a);
            }
            notifyDataSetChanged();
        }

        /** Rows: all others, adding a site, the sites, then the applications. */
        @Override
        public int getCount() {
            return 2 + sites.size() + rows.size();
        }

        @Override
        public Object getItem(int i) {
            return i < 2 + sites.size() ? null : rows.get(i - 2 - sites.size());
        }

        @Override
        public long getItemId(int i) {
            return i;
        }

        @Override
        public View getView(int i, View old, ViewGroup parent) {
            Holder h;
            if (old == null) {
                h = new Holder();
                LinearLayout row = row();
                h.icon = new ImageView(Main.this);
                row.addView(h.icon, new LinearLayout.LayoutParams(dp(40), dp(40)));
                h.name = label("", 16, TEXT);
                h.name.setSingleLine();
                h.name.setEllipsize(TextUtils.TruncateAt.END);
                row.addView(h.name, margins(0, WRAP, 14, 0, 8, 0, 1));
                h.star = new ImageView(Main.this);
                row.addView(h.star, margins(WRAP, WRAP, 0, 0, 8, 0));
                row.setTag(h);
                old = row;
            }
            h = (Holder) old.getTag();
            if (i == 0) {
                h.icon.setImageDrawable(glyph(Glyph.APPS, DIM, 24));
                h.icon.setScaleType(ImageView.ScaleType.CENTER);
                h.name.setText(R.string.others);
                h.star.setImageDrawable(glyph(direct ? Glyph.DIRECT : Glyph.GLOBE, TEXT, 20));
                old.setOnClickListener(v -> {
                    PopupMenu m = new PopupMenu(Main.this, v, Gravity.END);
                    m.getMenu().add(0, 0, 0, R.string.d_vpn);
                    m.getMenu().add(0, 1, 1, R.string.r_direct);
                    m.setOnMenuItemClickListener(it -> {
                        core.send("set", "key", "default", "value", it.getItemId() == 1 ? "direct" : "vpn");
                        return true;
                    });
                    m.show();
                });
                return old;
            }
            if (i == 1) {
                h.icon.setImageDrawable(glyph(Glyph.PLUS, DIM, 22));
                h.icon.setScaleType(ImageView.ScaleType.CENTER);
                h.name.setText(R.string.add_site);
                h.star.setImageDrawable(null);
                old.setOnClickListener(v -> siteDialog());
                return old;
            }
            if (i < 2 + sites.size()) {
                final String[] site = sites.get(i - 2);
                h.icon.setImageDrawable(glyph(Glyph.GLOBE, DIM, 22));
                h.icon.setScaleType(ImageView.ScaleType.CENTER);
                h.name.setText(site[0]);
                h.star.setImageDrawable(routeGlyph(site[1].equals("default") ? null : site[1]));
                old.setOnClickListener(v -> routeMenu(v, true, (route) -> {
                    if (route == null) core.send("unsite", "name", site[0]);
                    else core.send("site", "name", site[0], "route", route);
                }));
                return old;
            }
            final AppInfo a = rows.get(i - 2 - sites.size());
            h.icon.setScaleType(ImageView.ScaleType.FIT_CENTER);
            h.icon.setImageDrawable(a.icon);
            h.name.setText(a.name);
            String rule = routes.get(a.pkg);
            // no rule of its own, and the list keeps it outside: direct, dimmed
            h.star.setImageDrawable(rule == null && outside.contains(a.pkg) ? glyph(Glyph.DIRECT, DIM, 20) : routeGlyph(rule));
            old.setOnClickListener(v -> routeMenu(v, false, (route) -> core.send("rule", "app", a.pkg, "name", a.name, "route", route)));
            return old;
        }
    }

    private interface Picked {
        /** null: remove (sites only) */
        void route(String route);
    }

    private Drawable routeGlyph(String route) {
        if (route == null) return glyph(Glyph.DOT, LINE, 20);
        if (route.equals("direct")) return glyph(Glyph.DIRECT, TEXT, 20);
        if (route.equals("dpi")) return glyph(Glyph.BOLT, TEXT, 20);
        if (route.equals("block")) return glyph(Glyph.BLOCK, RED, 20);
        return glyph(Glyph.GLOBE, TEXT, 20);
    }

    private void routeMenu(View anchor, boolean removable, final Picked picked) {
        final String[] names = {"default", "vpn", "direct", "dpi", "block"};
        int[] labels = {R.string.r_default, R.string.r_vpn, R.string.r_direct, R.string.r_dpi, R.string.r_block};
        PopupMenu m = new PopupMenu(this, anchor, Gravity.END);
        for (int k = 0; k < names.length; k++) m.getMenu().add(0, k, k, labels[k]);
        if (removable) m.getMenu().add(0, names.length, names.length, R.string.remove);
        m.setOnMenuItemClickListener(it -> {
            int k = it.getItemId();
            picked.route(k < names.length ? names[k] : null);
            return true;
        });
        m.show();
    }

    private void siteDialog() {
        final EditText in = new EditText(this);
        in.setHint(R.string.site_hint);
        in.setSingleLine();
        in.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        FrameLayout box = new FrameLayout(this);
        box.setPadding(dp(20), dp(12), dp(20), 0);
        box.addView(in);
        new AlertDialog.Builder(this)
                .setTitle(R.string.add_site)
                .setView(box)
                .setPositiveButton(R.string.add, (dlg, w) -> core.send("site", "name", in.getText().toString().trim(), "route", "vpn"))
                .setNegativeButton(R.string.cancel, null)
                .show();
    }

    // ------------------------------------------------------------ settings

    private View settingsScreen() {
        JSONObject s = core.state;
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(20), dp(16), dp(20), dp(16));

        col.addView(caption(R.string.sec_mode, true));
        col.addView(toggle(R.string.s_simple, R.string.s_simple_d, mode == SIMPLE, "simple"));
        if (mode == SIMPLE) {
            // nothing to set: the subscription, and what any app must have
            col.addView(caption(R.string.sec_subscription, false));
            StringBuilder names = new StringBuilder();
            JSONArray subs = s.optJSONArray("subs");
            for (int i = 0; subs != null && i < subs.length(); i++) {
                String n = subs.optJSONObject(i).optString("name");
                if (n.isEmpty()) continue;
                if (names.length() > 0) names.append(", ");
                names.append(n);
            }
            View sub = setting(names.length() > 0 ? names.toString() : getString(R.string.s_sub), getString(R.string.s_sub_d),
                    button(Glyph.REFRESH, DIM, v -> core.send("refresh")));
            sub.setOnClickListener(v -> addDialog());
            col.addView(sub);
            about(col);
            ScrollView simple = new ScrollView(this);
            simple.addView(col);
            return simple;
        }

        col.addView(caption(R.string.sec_connection, false));
        col.addView(toggle(R.string.s_failover, R.string.s_failover_d, s.optBoolean("failover", true), "failover"));
        col.addView(toggle(R.string.s_exit, R.string.s_exit_d, s.optBoolean("exitcheck", true), "exitcheck"));

        // what is blocked while the VPN is not working: Android's own
        // lockdown, and the apps held after Disconnect
        col.addView(caption(R.string.sec_protection, false));
        ImageView go = new ImageView(this);
        go.setImageDrawable(glyph(Glyph.CHEVRON, DIM, 18));
        View always = setting(R.string.s_always, R.string.s_always_d, go);
        always.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Settings.ACTION_VPN_SETTINGS));
            } catch (Exception e) {
                // a system without that screen
            }
        });
        col.addView(always);
        col.addView(toggle(R.string.s_guard, R.string.s_guard_d, s.optBoolean("guard", true), "guard"));

        col.addView(caption(R.string.sec_routes, false));
        col.addView(toggle(R.string.s_rudirect, R.string.s_rudirect_d, s.optBoolean("rudirect", true), "rudirect"));
        col.addView(toggle(R.string.s_ruapps, R.string.s_ruapps_d, s.optBoolean("ruapps", true), "ruapps"));

        final String[] modes = {"block", "tunnel", "system"};
        final int[] labels = {R.string.ipv6_block, R.string.ipv6_tunnel, R.string.ipv6_system};
        final TextView mode = label("", 15, TEXT);
        String now = s.optString("ipv6", "block");
        for (int i = 0; i < modes.length; i++) if (modes[i].equals(now)) mode.setText(labels[i]);
        View ipv6 = setting(R.string.s_ipv6, R.string.s_ipv6_d, mode);
        ipv6.setOnClickListener(v -> {
            PopupMenu m = new PopupMenu(this, mode, Gravity.END);
            for (int i = 0; i < modes.length; i++) m.getMenu().add(0, i, i, labels[i]);
            m.setOnMenuItemClickListener(it -> {
                mode.setText(labels[it.getItemId()]);
                core.send("set", "key", "ipv6", "value", modes[it.getItemId()]);
                return true;
            });
            m.show();
        });
        // rare: folded away until asked for
        final LinearLayout more = new LinearLayout(this);
        more.setOrientation(LinearLayout.VERTICAL);
        more.addView(ipv6);
        more.setVisibility(advanced ? View.VISIBLE : View.GONE);
        col.addView(fold(R.string.sec_advanced, more));
        col.addView(more);

        about(col);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(col);
        return scroll;
    }

    /** The end of the settings in either mode: the report, the policy, the version. */
    private void about(LinearLayout col) {
        col.addView(caption(R.string.sec_about, false));
        ImageView send = new ImageView(this);
        send.setImageDrawable(glyph(Glyph.CHEVRON, DIM, 18));
        View report = setting(R.string.s_report, R.string.s_report_d, send);
        report.setOnClickListener(v -> {
            final JSONObject state = core.state;
            new Thread(() -> {
                final String name = Report.save(this, state);
                runOnUiThread(() -> {
                    if (name == null) {
                        toast(getString(R.string.report_failed));
                        return;
                    }
                    toast(getString(R.string.report_saved, name));
                    try {
                        startActivity(new Intent(Intent.ACTION_VIEW, Report.issue(this, name)));
                    } catch (Exception e) {
                        // no browser
                    }
                });
            }).start();
        });
        col.addView(report);

        // Google Play asks for the policy to be reachable from inside the app
        ImageView open = new ImageView(this);
        open.setImageDrawable(glyph(Glyph.CHEVRON, DIM, 18));
        View privacy = setting(R.string.s_privacy, R.string.s_privacy_d, open);
        privacy.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, android.net.Uri.parse(PRIVACY)));
            } catch (Exception e) {
                // no browser
            }
        });
        col.addView(privacy);

        TextView version = label("BLACKWALL " + Core.version(this), 12, DIM);
        version.setPadding(0, dp(24), 0, 0);
        col.addView(version);
    }

    /** A section's title in small capitals. */
    private TextView caption(int text, boolean first) {
        TextView t = label(getString(text), 12, DIM);
        t.setLetterSpacing(0.06f);
        t.setPadding(0, first ? dp(4) : dp(24), 0, dp(2));
        return t;
    }

    /** A section title that shows or hides `body` (kept while the app runs). */
    private View fold(int text, final View body) {
        LinearLayout head = new LinearLayout(this);
        head.setGravity(Gravity.CENTER_VERTICAL);
        TextView t = caption(text, false);
        t.setPadding(0, 0, dp(4), 0);
        head.addView(t);
        final ImageView mark = new ImageView(this);
        mark.setImageDrawable(glyph(Glyph.CHEVRON, DIM, 14));
        mark.setRotation(advanced ? 90 : 0);
        head.addView(mark);
        head.setPadding(0, dp(24), 0, dp(10));
        head.setOnClickListener(v -> {
            advanced = !advanced;
            body.setVisibility(advanced ? View.VISIBLE : View.GONE);
            mark.setRotation(advanced ? 90 : 0);
        });
        return head;
    }

    private View toggle(int title, int text, boolean on, final String key) {
        Switch sw = new Switch(this);
        sw.setChecked(on);
        sw.setOnCheckedChangeListener((b, checked) -> core.send("set", "key", key, "on", checked));
        View row = setting(title, text, sw);
        row.setOnClickListener(v -> sw.toggle());
        return row;
    }

    private View setting(int title, int text, View control) {
        return setting(getString(title), getString(text), control);
    }

    private View setting(String title, String text, View control) {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(14), 0, dp(14));
        LinearLayout words = new LinearLayout(this);
        words.setOrientation(LinearLayout.VERTICAL);
        words.addView(label(title, 16, TEXT));
        if (!text.isEmpty()) {
            TextView more = label(text, 13, DIM);
            more.setPadding(0, dp(4), 0, 0);
            words.addView(more);
        }
        row.addView(words, margins(0, WRAP, 0, 0, 16, 0, 1));
        row.addView(control);
        return row;
    }

    // ------------------------------------------------------------ pieces

    private int dp(float v) {
        return Math.round(v * density);
    }

    private TextView label(String text, int sp, int color) {
        TextView t = new TextView(this);
        t.setText(text);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        t.setTextColor(color);
        return t;
    }

    /** The two letters of a country in a rounded box. */
    private TextView badge() {
        TextView t = label("", 12, TEXT);
        t.setTypeface(Typeface.MONOSPACE);
        t.setGravity(Gravity.CENTER);
        t.setBackground(round(CARD, 8));
        t.setLayoutParams(new LinearLayout.LayoutParams(dp(36), dp(28)));
        return t;
    }

    private Drawable glyph(int kind, int color, int sizeDp) {
        Glyph g = new Glyph(kind, color);
        g.setBounds(0, 0, dp(sizeDp), dp(sizeDp));
        return new android.graphics.drawable.InsetDrawable(g, 0) {
            @Override
            public int getIntrinsicWidth() {
                return dp(sizeDp);
            }

            @Override
            public int getIntrinsicHeight() {
                return dp(sizeDp);
            }
        };
    }

    private ImageView button(int kind, int color, View.OnClickListener click) {
        ImageView v = new ImageView(this);
        v.setImageDrawable(glyph(kind, color, 22));
        v.setScaleType(ImageView.ScaleType.CENTER);
        v.setOnClickListener(click);
        v.setLayoutParams(new LinearLayout.LayoutParams(dp(48), dp(48)));
        return v;
    }

    private GradientDrawable round(int color, int radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(radiusDp));
        return g;
    }

    private LinearLayout row() {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(20), dp(10), dp(12), dp(10));
        row.setMinimumHeight(dp(60));
        return row;
    }

    private ListView list() {
        ListView list = new ListView(this);
        list.setDivider(null);
        list.setSelector(new android.graphics.drawable.ColorDrawable(0));
        list.setVerticalScrollBarEnabled(false);
        return list;
    }

    private LinearLayout.LayoutParams margins(int w, int h, int l, int t, int r, int b) {
        return margins(w, h, l, t, r, b, 0);
    }

    private LinearLayout.LayoutParams margins(int w, int h, int l, int t, int r, int b, float weight) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(w, h, weight);
        p.setMargins(dp(l), dp(t), dp(r), dp(b));
        return p;
    }

    private void toast(String text) {
        Toast.makeText(this, text, Toast.LENGTH_SHORT).show();
    }
}
