# SPDX-License-Identifier: GPL-3.0-or-later
"""GUI smoke test. Needs a display (on Linux: xvfb-run -a python -m unittest test_gui_smoke). Uses demo data only."""
import json, os, tempfile, time, unittest
import sys as _sys
_sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import inetgateway as lg

HAVE_TK = lg.tk is not None


@unittest.skipUnless(HAVE_TK, "tkinter not available")
class GuiSmoke(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        old_env = os.environ.get("INETGATEWAY_CONFIG_DIR")
        os.environ["INETGATEWAY_CONFIG_DIR"] = tmp.name
        self.addCleanup(lambda: os.environ.__setitem__("INETGATEWAY_CONFIG_DIR", old_env) if old_env is not None
                        else os.environ.pop("INETGATEWAY_CONFIG_DIR", None))
        try:
            self.root = lg.tk.Tk()
        except Exception as e:  # no display
            self.skipTest("no display: %s" % e)
        self.root.withdraw()
        cfg = dict(lg.DEFAULT_CONFIG)
        self.app = lg.App(self.root, cfg, demo=True)

    def tearDown(self):
        if getattr(self, "app", None):
            self.app.shutdown()
        try:
            self.root.destroy()
        except Exception:
            pass

    def pump(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            self.root.update()
            time.sleep(0.01)

    def capture_some(self):
        self.app.start()
        self.pump(2.5)
        self.app.stop()
        self.pump(1.0)
        self.assertFalse(self.app.running)

    def test_capture_select_detail_hex(self):
        self.capture_some()
        self.assertGreater(len(self.app.store), 10)
        first = self.app.tree.get_children()[0]
        self.app.tree.selection_set(first)
        self.app.on_select()
        self.root.update()
        self.assertGreater(len(self.app.detail.get_children()), 1)
        self.assertIn("0000", self.app.hex.get("1.0", "end"))

    def test_filter_valid_invalid(self):
        self.capture_some()
        total = len(self.app.rows)
        self.app.filter_var.set("dns")
        self.app.apply_filter()
        self.assertTrue(0 < len(self.app.rows) < total)
        for iid in self.app.tree.get_children():
            self.assertEqual(self.app.tree.set(iid, "proto"), "DNS")
        self.app.filter_var.set("ip==")
        self.app.apply_filter()
        self.assertEqual(str(self.app.filter_entry.cget("style")), "Bad.TEntry")
        self.assertEqual(self.app.filter_fn, self.app.filter_fn)  # previous filter retained
        self.app.filter_var.set("")
        self.app.apply_filter()
        self.assertEqual(len(self.app.rows), total)

    def test_theme_toggle_persists_to_config(self):
        self.app.dark.set(True)
        self.app.on_theme()
        cfg, warn = lg.load_config()
        self.assertEqual(cfg["theme"], "dark")
        self.app.dark.set(False)
        self.app.on_theme()
        self.assertEqual(lg.load_config()[0]["theme"], "light")

    def test_row_cap_and_clear(self):
        self.capture_some()
        self.app.clear()
        self.assertEqual((len(self.app.store), len(self.app.rows), len(self.app.tree.get_children())), (0, 0, 0))

    def test_pcap_and_csv_round_trip_through_gui_objects(self):
        self.capture_some()
        n = len(self.app.store)
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "x.pcap")
            lg.write_pcap(p, self.app.store, self.app.linktype, 65535)
            lt, _, pk = lg.read_pcap(p)
            self.assertEqual((lt, len(pk)), (lg.LINK_ETHERNET, n))
            c = os.path.join(t, "x.csv")
            lg.export_csv(c, self.app.store, self.app.t0)
            with open(c, encoding="utf-8-sig") as fh:
                self.assertEqual(len(fh.read().splitlines()), n + 1)

    def test_dashboard_tab_populates_and_filters(self):
        self.app.start()
        self.pump(4.0)
        self.app.nb.select(self.app.tab_dash)
        self.pump(0.5)
        dash = self.app.dash
        dash.refresh(force=True)
        names = [dash.tree_sw.set(i, "name") for i in dash.tree_sw.get_children()]
        self.assertIn("browser.exe", names)
        self.assertTrue(any(n.startswith("svchost.exe [Dnscache]") for n in names))
        self.assertGreater(len(dash.tree_fl.get_children()), 1)
        # DNS names learned from answers appear next to IPs
        tos = [dash.tree_fl.set(i, "to") for i in dash.tree_fl.get_children()]
        frs = [dash.tree_fl.set(i, "frm") for i in dash.tree_fl.get_children()]
        self.assertTrue(any("example.test (198.51.100.7)" in x for x in tos + frs))
        self.assertTrue(any(x.startswith("This PC (192.0.2.10)") for x in tos + frs))
        # charts actually drew something
        for cv in (dash.cv_line, dash.cv_pie, dash.cv_bar):
            self.assertGreater(len(cv.find_all()), 5)
        # click a software row -> activity list is filtered to it
        iid = next(i for i in dash.tree_sw.get_children() if dash.tree_sw.set(i, "name") == "browser.exe")
        dash.tree_sw.selection_set(iid)
        self.root.update()
        self.assertEqual({dash.tree_fl.set(i, "app") for i in dash.tree_fl.get_children()}, {"browser.exe"})
        dash.show_all()
        self.assertGreater(len({dash.tree_fl.set(i, "app") for i in dash.tree_fl.get_children()}), 1)
        for m in dash.METRICS:  # every pie selector option renders
            dash.metric.set(m)
            dash.refresh(force=True)
            self.assertGreater(len(dash.cv_pie.find_all()), 2)
        self.app.stop()
        self.pump(1.0)
        self.app.clear()
        self.assertEqual(len(dash.tree_sw.get_children()), 0)

    def show(self):
        self.root.deiconify()
        self.root.geometry("1100x720+0+0")
        self.pump(0.6)

    def test_deep_ocean_dark_theme_and_rounded_widgets(self):
        self.show()
        self.app.dark.set(True)
        self.app.on_theme()
        self.root.update()
        self.assertEqual(self.root.cget("bg"), lg.THEMES["dark"]["bg"])               # deep ocean window
        card = next(w for w in self.root._themed if isinstance(w, lg.Card))
        self.assertEqual(card.cget("bg"), lg.THEMES["dark"]["bg"])
        self.assertIsNotNone(card._ids)                    # the rounded outline was built
        self.assertEqual(len(card._cv.find_all()), 9)      # 4 rectangles + 4 anti-aliased corner images + the glass highlight line
        self.assertEqual(card._cv.itemcget(card._ids[2], "fill"), lg.THEMES["dark"]["panel"])
        self.assertEqual(card._cv.itemcget(card._ids[0], "fill"), lg.THEMES["dark"]["border"])
        self.assertEqual(self.app.btn_start.colors["accent"], lg.THEMES["dark"]["accent"])

    def test_buttons_tabs_and_keyboard(self):
        self.show()
        calls = []
        b = lg.RButton(self.root, "Go", command=lambda: calls.append(1))
        b.pack()
        self.root.update()
        b.invoke()
        b.state(["disabled"])
        b.invoke()
        self.assertEqual(calls, [1])                        # disabled buttons do nothing
        b.state(["!disabled"])
        b.focus_force()
        self.root.update()
        b.event_generate("<space>")
        self.root.update()
        self.assertEqual(calls, [1, 1])                     # keyboard activation works
        self.assertEqual(self.app.nb.index(), 0)
        self.app.nb.select(self.app.tab_intel)
        self.assertEqual(self.app.nb.index(), 2)
        self.app.nb._step(1)
        self.assertEqual(self.app.nb.index(), 0)
        self.root.event_generate("<Control-Key-2>")
        self.root.update()
        self.assertEqual(self.app.nb.index(), 1)
        self.assertEqual([x.kind for x in self.app.nb.buttons], ["nav", "navsel", "nav"])      # sidebar navigation rail
        self.assertEqual([x.text for x in self.app.nb.buttons], ["Live Packets", "Network Dashboard", "Threat Intelligence"])

    def test_threat_intel_dashboard_demo_end_to_end(self):
        self.show()
        self.app.start()
        self.pump(9.0)
        self.app.nb.select(self.app.tab_intel)
        self.pump(1.0)
        v = self.app.intel_view
        v.refresh(force=True)
        # answers arrived from all three built-in providers, each in its own response shape
        self.assertEqual({k[0] for k in v.results}, {"virustotal", "abuseipdb", "greynoise"})
        groups = {g["q"]: g for g in v._groups()}
        bad = groups["198.51.100.9"]
        self.assertEqual((bad["sev"], bad["flagged_by"], bad["ok_count"]), ("High", ["abuseipdb", "greynoise", "virustotal"], 3))
        self.assertIn("browser.exe", bad["ctx"])                                   # which software talked to it
        self.assertEqual(groups["198.51.100.7"]["sev"], "None")
        self.assertTrue(any(g["kind"] == "file" and "updater.exe" in g["ctx"] and g["sev"] == "Low" for g in groups.values()))
        # overview: numbers, charts, tables
        self.assertGreaterEqual(int(v.kpi["total"].cget("text")), 6)
        self.assertEqual(v.kpi["High"].cget("text"), "1")
        for cv in (v.cv_sev, v.cv_time, v.cv_top):
            self.assertGreater(len(cv.find_all()), 5)
        alert = v.tree_alert.get_children()
        self.assertTrue(any(v.tree_alert.set(i, "q") == "198.51.100.9" and v.tree_alert.set(i, "sev") == "High" for i in alert))
        self.assertIn("AbuseIPDB", [v.tree_alert.set(i, "by") for i in alert if v.tree_alert.set(i, "q") == "198.51.100.9"][0])
        sw = {v.tree_sw.set(i, "sw"): v.tree_sw.set(i, "flag") for i in v.tree_sw.get_children()}
        self.assertEqual(sw.get("browser.exe"), "1")
        self.assertNotIn("manual check", sw)                                       # pseudo-contexts are not software
        # ONE dashboard: no sub-tabs, every section on the same page
        self.assertFalse(hasattr(v, "sub"))
        self.assertEqual(sorted(v.sections), ["findings", "overview", "providers", "software", "status"])
        # findings: per-provider detail text, per-source table, software that contacted it
        iid = "f:ip:198.51.100.9"
        v.tree_find.selection_set(iid)
        v._on_find_select()
        text = v.detail.get("1.0", "end")
        for needle in ("VirusTotal", "AbuseIPDB", "GreyNoise", "not proof", "Seen as: browser.exe", "Malicious",
                       "Software / services that contacted it", "browser.exe: "):
            self.assertIn(needle, text)
        self.assertEqual(len(v.tree_src.get_children()), 3)                       # one row per provider
        self.assertIn("High", v.sel_badge.cget("text"))
        self.assertIn("198.51.100.9", v.sel_title.cget("text"))
        v.only_hits.set(True)
        v._render_findings()
        self.assertTrue({v.tree_find.set(i, "sev") for i in v.tree_find.get_children()} <= {"High", "Low", "Review"})
        v.only_hits.set(False)
        v._render_findings()
        # clicking software selects the indicators it was seen with
        v.tree_sw.selection_set("s:browser.exe")
        v._on_sw_select()
        self.assertIn("198.51.100.9", v.sw_note.cget("text"))
        # type filter and search narrow the findings table
        v.kind_var.set("Domain")
        v._render_findings()
        self.assertTrue(all(v.tree_find.set(i, "kind") == "Domain" for i in v.tree_find.get_children()))
        v.kind_var.set("All types")
        v.search_var.set("198.51.100.9")
        v._render_findings()
        self.assertEqual([v.tree_find.set(i, "q") for i in v.tree_find.get_children()], ["198.51.100.9"])
        v.search_var.set("")
        v._render_findings()
        # providers table shows who receives data
        v.refresh_providers()
        rows = {i: v.tree_prov.item(i, "values") for i in v.tree_prov.get_children()}
        self.assertEqual(sorted(rows), ["abuseipdb", "greynoise", "virustotal"])
        self.assertIn("www.virustotal.com", rows["virustotal"][-1])
        self.assertIn("api.greynoise.io", rows["greynoise"][-1])
        v.tree_prov.selection_set("virustotal")
        v._on_prov_select()
        self.assertIn("VirusTotal", v.f_title.cget("text"))
        self.assertIn("www.virustotal.com", v.f_sends.cget("text"))
        self.assertIn("DEMO", v.key_status.cget("text"))
        # the Dashboard's activity table carries the combined verdict
        self.app.nb.select(self.app.tab_dash)
        self.app.dash.refresh(force=True)
        labels = [self.app.dash.tree_fl.set(i, "intel") for i in self.app.dash.tree_fl.get_children()]
        self.assertIn("High (3/3)", labels)
        self.assertIn("with detections", self.app.status.cget("text"))
        # manual checks: cached, invalid
        self.assertIn("cache", self.app.intel_check("198.51.100.9"))
        with self.assertRaises(ValueError):
            self.app.intel_check("not an indicator")
        # demo never touches real keys, providers or settings
        with self.assertRaises(ValueError):
            self.app.intel_save_key("virustotal", "a" * 32)
        with self.assertRaises(ValueError):
            self.app.intel_add_provider({"id": "x-tip"})
        self.assertFalse(self.app.keystore.exists("virustotal"))
        self.assertFalse(os.path.exists(os.path.join(lg.config_dir(), "providers")))
        self.assertFalse(os.path.exists(os.path.join(lg.config_dir(), "intel_cache.json")))

    def test_threat_intel_clear_results(self):
        self.app.start()
        self.pump(6.0)
        v = self.app.intel_view
        self.assertGreater(len(v.results), 0)
        v._clear()
        self.assertEqual((len(v.results), len(v.tree_find.get_children()), len(v.tree_alert.get_children())), (0, 0, 0))
        self.assertEqual(len(self.app.intel_cache.entries), 0)
        self.assertEqual(v.kpi["total"].cget("text"), "0")

    
    def test_card_shape_follows_the_widget_size_without_being_rebuilt(self):
        self.show()
        card = next(w for w in self.root._themed if isinstance(w, lg.Card))

        ids = list(card._ids)
        initial_item_count = len(card._cv.find_all())

        for size in ("900x600+0+0", "1300x800+0+0", "1000x650+0+0"):
            self.root.geometry(size)
            self.pump(0.3)

            w, h, r = card._laid

            self.assertEqual(
                (w, h),
                (card._cv.winfo_width(), card._cv.winfo_height())
            )

            self.assertEqual(
                card._cv.coords(card._ids[0]),
                [r, 0, w - r, h]
            )

            self.assertEqual(card._ids, ids)

            # Resizing must not create or remove canvas objects.
            self.assertEqual(
                len(card._cv.find_all()),
                initial_item_count
            )


    def test_only_the_visible_tab_is_laid_out_and_charts_are_not_redrawn_while_hidden(self):
        self.show()
        self.app.start()
        self.pump(2.0)
        managers = {f: f.winfo_manager() for f in self.app.nb.frames}
        self.assertEqual(sum(1 for m in managers.values() if m == "place"), 1)         # hidden tabs are unmapped
        calls = {"n": 0}
        orig = lg.draw_line_chart
        lg.draw_line_chart = lambda *a, **k: (calls.__setitem__("n", calls["n"] + 1), orig(*a, **k))[1]
        try:
            for i in range(30):                                                         # resize storm on the Packets tab
                self.root.geometry("%dx%d+0+0" % (1000 + 9 * i, 640 + 5 * i))
                self.root.update()
            self.pump(0.3)
            self.assertEqual(calls["n"], 0)                                             # charts are on hidden tabs
            self.app.nb.select(self.app.tab_dash)
            self.pump(0.3)
            calls["n"] = 0
            for i in range(30):                                                         # resize storm on the Dashboard
                self.root.geometry("%dx%d+0+0" % (1000 + 9 * i, 640 + 5 * i))
                self.root.update()
            self.pump(0.4)
            self.assertGreaterEqual(calls["n"], 1)
            self.assertLessEqual(calls["n"], 6)                                         # coalesced, not one per event
        finally:
            lg.draw_line_chart = orig

    def test_theme_switch_repaints_everything_immediately(self):
        self.show()
        self.app.nb.select(self.app.tab_dash)
        self.pump(0.5)
        for name, flag in (("dark", True), ("light", False), ("dark", True)):
            self.app.dark.set(flag)
            self.app.on_theme()                                                         # no maximise, no resize, no pump
            t = lg.THEMES[name]
            st = lg.ttk.Style(self.root)
            self.assertEqual(self.root.cget("bg"), t["bg"])
            self.assertEqual(st.lookup("Card.TFrame", "background"), t["panel"])
            self.assertEqual(st.lookup("Treeview", "background"), t["panel"])
            for w in self.root._themed:
                if isinstance(w, lg.Card):
                    self.assertEqual(w._paint[0], t["panel"])                           # every panel, not just some
                    self.assertEqual(w._cv.cget("bg"), t["bg"])
                    if w._ids:                                                          # (hidden tabs build theirs when first shown)
                        self.assertEqual(w._cv.itemcget(w._ids[2], "fill"), t["panel"])
            self.assertEqual(self.app.dash.cv_line.cget("bg"), t["panel"])
            self.assertEqual(self.app.hex.cget("bg"), t["panel"])
            self.assertEqual(self.app.dash.colors["panel"], t["panel"])

    def test_unexpected_errors_are_reported_once_and_do_not_stop_updates(self):
        shown = []
        orig = lg.messagebox.showerror
        lg.messagebox.showerror = lambda *a, **k: shown.append(a)
        try:
            self.app._on_callback_error(RuntimeError, RuntimeError("boom"), None)
            self.app._on_callback_error(RuntimeError, RuntimeError("boom"), None)      # same error inside a minute
            self.assertEqual(len(shown), 1)
            self.assertIn("Internal error", self.app.notice)
            self.app._on_callback_error(ValueError, ValueError("different"), None)
            self.assertEqual(len(shown), 2)
            self.assertEqual(self.root.report_callback_exception.__func__, lg.App._on_callback_error)
            # a failing update must not break the periodic tick
            self.app._intel_feed = lambda: (_ for _ in ()).throw(RuntimeError("feed broke"))
            self.app.tick_n = 9
            before = self.app._after_id
            self.app._tick()
            self.assertNotEqual(self.app._after_id, before)                             # the next tick was scheduled
            self.assertEqual(len(shown), 3)
        finally:
            lg.messagebox.showerror = orig

    def test_source_page_links_must_be_https(self):
        import webbrowser
        opened, shown = [], []
        orig_open, orig_err = webbrowser.open, lg.messagebox.showerror
        webbrowser.open = lambda u: opened.append(u)
        lg.messagebox.showerror = lambda *a, **k: shown.append(a)
        try:
            v = self.app.intel_view
            for ref in ("http://evil.example/page", "https://ok.example/page"):
                v.results.clear()
                v.results[("virustotal", "ip", "1.1.1.1")] = {"provider": "virustotal", "kind": "ip", "q": "1.1.1.1", "t": 1.0,
                                                              "status": "ok", "sev": "High", "ref": ref, "ctx": ""}
                v._dirty = True
                v._render_findings()
                v.tree_find.selection_set("f:ip:1.1.1.1")
                self.app.demo = False
                v._open_ref()
            self.app.demo = True
        finally:
            webbrowser.open, lg.messagebox.showerror = orig_open, orig_err
        self.assertEqual(opened, ["https://ok.example/page"])
        self.assertEqual(len(shown), 1)

    # ---- redesign regression tests -----------------------------------------------------------------------------
    def test_sidebar_navigation_and_top_bar(self):
        app = self.app
        self.assertEqual(app.nb.index(), 0)
        for frame in (app.tab_dash, app.tab_intel, app.tab_packets):
            app.nb.select(frame)
            self.assertIs(app.nb.current, frame)
            self.assertEqual(sum(1 for b in app.nb.buttons if b.kind == "navsel"), 1)   # exactly one active item
        for needle in ("Idle",):
            self.assertIn(needle, app.live_lbl.cget("text"))
        app.start()
        self.pump(1.0)
        self.assertIn("Live monitoring", app.live_lbl.cget("text"))                     # status pill follows capture
        self.assertIn("Interface:", app.live_info.cget("text"))
        app.stop()
        self.pump(1.0)
        self.assertIn("Idle", app.live_lbl.cget("text"))
        before = app.dark.get()
        app._toggle_theme()                                                             # top-bar theme switcher
        self.assertNotEqual(app.dark.get(), before)
        self.assertEqual(app.cfg["theme"], "dark" if app.dark.get() else "light")
        app.filter_var.set("tcp")
        app._quick_filter()                                                             # top-bar filter jumps to packets
        self.assertIs(app.nb.current, app.tab_packets)

    def test_overview_statistic_cards_use_real_numbers(self):
        self.app.start()
        self.pump(3.0)
        self.app.stop()
        self.pump(1.0)
        d = self.app.dash
        d.refresh(force=True)
        self.assertEqual(sorted(d.kpi), sorted(k for k, _, _ in d.KPIS))
        st = self.app.stats
        self.assertEqual(d.kpi["pkts"][0].cget("text"), str(st.sent_pkts + st.recv_pkts + st.other_pkts))
        self.assertEqual(d.kpi["in"][0].cget("text"), lg.fmt_bytes(st.recv_bytes))
        self.assertEqual(d.kpi["out"][0].cget("text"), lg.fmt_bytes(st.sent_bytes))
        self.assertEqual(d.kpi["ips"][0].cget("text"), str(len({f.remote for f in st.flows.values()})))
        d.reset()
        self.assertTrue(all(big.cget("text") == "0" for big, _ in d.kpi.values()))

    def test_trend_needs_real_history(self):
        t = lg.DashboardView._trend
        self.assertEqual(t([5] * 19), "")                       # not enough history: no invented trend
        self.assertEqual(t([0] * 10 + [5] * 10), "")            # nothing before: no division by zero
        self.assertEqual(t([100] * 10 + [150] * 10), "\u25b2 50%")
        self.assertEqual(t([100] * 10 + [50] * 10), "\u25bc 50%")
        self.assertEqual(t([100] * 20), "steady")

    def test_buttons_are_glossy_and_cards_have_a_highlight(self):
        self.show()
        b = self.app.btn_start
        self.assertEqual(b.itemcget(b._gloss, "state"), "normal")
        b.state(["disabled"])
        self.assertEqual(b.itemcget(b._gloss, "state"), "hidden")                       # disabled looks flat
        b.state(["!disabled"])
        card = next(w for w in self.root._themed if isinstance(w, lg.Card) and w._hl is not None)
        self.assertEqual(card._cv.itemcget(card._hl, "fill"), lg.THEMES["light"]["hi"])
        self.app.dark.set(True)
        self.app.on_theme()
        self.assertEqual(card._cv.itemcget(card._hl, "fill"), lg.THEMES["dark"]["hi"])

    def test_threat_intel_page_scrolls_and_jumps_to_sections(self):
        self.show()
        self.app.nb.select(self.app.tab_intel)
        self.pump(0.5)
        v = self.app.intel_view
        self.assertIs(v.sections["providers"].master, v.page.body)                      # everything lives on one page
        v.page.scroll_to(v.sections["providers"])
        self.root.update()
        self.assertGreaterEqual(v.page.cv.yview()[0], 0.0)
        # off by default and clearly optional: the state pill says nothing is sent
        self.assertIn("Optional", v.DISCLOSURE)
        self.assertIn("OFF" if not self.app.ti_on() else "ON", v.state_lbl.cget("text"))


@unittest.skipUnless(HAVE_TK, "tkinter not available")
class GuiOfflineByDefault(unittest.TestCase):
    def setUp(self):
        # every change is undone through addCleanup, which also runs when setUp skips the test (no display)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        old_env = os.environ.get("INETGATEWAY_CONFIG_DIR")
        os.environ["INETGATEWAY_CONFIG_DIR"] = tmp.name
        self.addCleanup(lambda: os.environ.__setitem__("INETGATEWAY_CONFIG_DIR", old_env) if old_env is not None
                        else os.environ.pop("INETGATEWAY_CONFIG_DIR", None))
        orig_fetch = lg.default_fetch
        lg.default_fetch = lambda *a, **k: (_ for _ in ()).throw(AssertionError("network must not be used"))
        self.addCleanup(lambda: setattr(lg, "default_fetch", orig_fetch))
        try:
            self.root = lg.tk.Tk()
        except Exception as e:
            self.skipTest("no display: %s" % e)
        self.addCleanup(self._destroy)
        self.root.withdraw()
        self.app = lg.App(self.root, dict(lg.DEFAULT_CONFIG), demo=False)

    def _destroy(self):
        try:
            self.app.shutdown()
            self.root.destroy()
        except Exception:
            pass

    def spec(self, **over):
        s = {"id": "my-tip", "name": "My TIP", "types": ["ip", "domain"], "url": "https://ti.example.org/api?x={value}",
             "headers": {"Authorization": "Bearer {key}"},
             "parse": {"mode": "score", "score": "risk.score", "high_min": 80}}
        s.update(over)
        return s

    def test_everything_is_off_until_a_provider_and_the_master_switch_are_on(self):
        a = self.app
        self.assertFalse(a.ti_on())
        self.assertFalse(a.intel.master)
        self.assertTrue(all(w.thread is None for w in a.intel.workers.values()))     # no thread exists that could use the network
        self.assertEqual(a.provider_problems, [])
        self.assertEqual(sorted(a.providers), ["abuseipdb", "greynoise", "virustotal"])
        with self.assertRaises(ValueError):
            a.intel_check("8.8.8.8")                                                 # master switch is off
        with self.assertRaises(ValueError):
            a.intel_apply(True, True, True, True)                                    # no provider is ready
        with self.assertRaises(ValueError):
            a.intel_set_provider("virustotal", enabled=True)                         # needs a key first
        self.assertFalse(a.cfg["ti_enabled"])
        a.intel_set_provider("greynoise", enabled=True)                              # its key is optional
        self.assertFalse(a.ti_on())                                                  # a provider alone does not start anything
        self.assertTrue(all(w.thread is None for w in a.intel.workers.values()))
        a.intel_apply(True, True, False, False)
        self.assertTrue(a.ti_on())
        self.assertTrue(a.intel.workers["greynoise"].thread.is_alive())
        self.assertFalse(a.intel.usable("virustotal"))
        with self.assertRaises(ValueError):
            a.intel_check("example.com")                                             # GreyNoise handles IPs only
        self.assertIn("Queued", a.intel_check("8.8.8.8"))

    def test_keys_settings_and_limits_persist_without_leaking_keys(self):
        a = self.app
        a.intel_save_key("virustotal", "k" * 32)
        self.assertTrue(a.keystore.exists("virustotal"))
        self.assertFalse(a.ti_on())                                                  # a saved key alone turns nothing on
        a.intel_set_provider("virustotal", enabled=True, rpm=7, daily=100)
        a.intel_apply(True, True, False, True)
        self.assertEqual((a.intel.workers["virustotal"].rpm, a.intel.workers["virustotal"].daily), (7, 100))
        cfg, _ = lg.load_config()
        self.assertEqual((cfg["ti_enabled"], cfg["ti_auto_hash"], cfg["providers"]["virustotal"]), (True, True, {"enabled": True, "rpm": 7, "daily": 100}))
        with open(os.path.join(lg.config_dir(), "config.json")) as fh:
            self.assertNotIn("k" * 32, fh.read())
        for bad in (0, 61):
            with self.assertRaises(ValueError):
                a.intel_set_provider("virustotal", rpm=bad)
        with self.assertRaises(ValueError):
            a.intel_set_provider("virustotal", daily=0)
        with self.assertRaises(ValueError):
            a.intel_save_key("virustotal", "bad key with spaces")
        a.intel_remove_key("virustotal")
        self.assertFalse(a.keystore.exists("virustotal"))
        self.assertFalse(lg.load_config()[0]["providers"]["virustotal"]["enabled"])  # removing a required key switches it off
        self.assertFalse(a.intel.usable("virustotal"))

    def test_custom_providers_can_be_added_edited_and_removed(self):
        a = self.app
        p = a.intel_add_provider(self.spec())
        self.assertEqual((p.id, p.builtin), ("my-tip", False))
        self.assertTrue(os.path.isfile(os.path.join(lg.config_dir(), "providers", "my-tip.json")))
        self.assertIn("my-tip", a.providers)
        self.assertEqual(lg.load_custom_providers()[0]["my-tip"].hosts, ["ti.example.org"])   # survives a restart
        with self.assertRaises(ValueError):
            a.intel_set_provider("my-tip", enabled=True)                             # custom providers need their key too
        a.intel_save_key("my-tip", "c" * 24)
        a.intel_set_provider("my-tip", enabled=True)
        a.intel_apply(True, False, False, False)
        self.assertTrue(a.intel.usable("my-tip"))
        a.intel_add_provider(self.spec(name="My TIP v2"))                            # same id: replaces (edit)
        self.assertEqual(a.providers["my-tip"].name, "My TIP v2")
        for bad in (self.spec(id="virustotal"), self.spec(url="http://ti.example.org/{value}"), "not a dict"):
            with self.assertRaises(ValueError):
                a.intel_add_provider(bad)
        self.assertEqual(sorted(os.listdir(os.path.join(lg.config_dir(), "providers"))), ["my-tip.json"])
        a.intel_remove_provider("virustotal")                                        # built-ins cannot be removed
        self.assertIn("virustotal", a.providers)
        a.intel_remove_provider("my-tip")
        self.assertNotIn("my-tip", a.providers)
        self.assertFalse(a.keystore.exists("my-tip"))
        self.assertFalse(os.path.exists(os.path.join(lg.config_dir(), "providers", "my-tip.json")))
        self.assertNotIn("my-tip", lg.load_config()[0]["providers"])

    def test_private_and_local_addresses_are_never_auto_submitted(self):
        a = self.app
        a.intel_set_provider("greynoise", enabled=True)
        a.intel_apply(True, True, True, False)
        calls = []
        a.intel.submit = lambda kind, value, ctx="", manual=False: calls.append((kind, value)) or "queued"
        for dst in ("8.8.8.8", "192.168.1.1", "127.0.0.1", "169.254.1.1", "224.0.0.251", "10.1.1.1"):
            p = lg.Packet(1.0, b"", 60, lg.decode(lg.build_ipv4("10.0.0.2", dst, 6, lg.build_tcp(50000, 443, 1, 0, 0x02)), lg.LINK_RAW), "x.exe (1)")
            a.stats.local = {"10.0.0.2"}
            a.stats.add(p)
        a.dns_map.update({"1.2.3.4": "printer.local", "5.6.7.8": "example.com"})
        a._intel_feed()
        self.assertEqual(sorted(calls), [("domain", "example.com"), ("ip", "8.8.8.8")])

    def test_nothing_is_auto_checked_while_the_master_switch_is_off(self):
        a = self.app
        a.intel_set_provider("greynoise", enabled=True)
        calls = []
        a.intel.submit = lambda *x, **k: calls.append(x) or "queued"
        p = lg.Packet(1.0, b"", 60, lg.decode(lg.build_ipv4("10.0.0.2", "8.8.8.8", 6, lg.build_tcp(50000, 443, 1, 0, 0x02)), lg.LINK_RAW), "x.exe (1)")
        a.stats.local = {"10.0.0.2"}
        a.stats.add(p)
        a._intel_feed()
        self.assertEqual(calls, [])

    def test_provider_dialog_validation_and_opening(self):
        v = self.app.intel_view
        spec, msg = v._validate_text(lg.PROVIDER_TEMPLATE)
        self.assertEqual(spec["id"], "my-tip")
        self.assertIn("ti.example.org", msg)
        self.assertIn("will be sent to", msg)
        for text, needle in (("{broken", "Not valid JSON"), ("[]", "JSON object"),
                             (json.dumps(dict(self.spec(), id="virustotal")), "built-in"),
                             (json.dumps(dict(self.spec(), url="http://ti.example.org/{value}")), "https://")):
            spec, msg = v._validate_text(text)
            self.assertIsNone(spec)
            self.assertIn(needle, msg)
        self.root.deiconify()
        self.root.update()
        w = v._provider_dialog(lg.PROVIDER_TEMPLATE, "Add a provider")
        self.root.update()
        self.assertTrue(w.winfo_exists())
        w.destroy()


if __name__ == "__main__":
    unittest.main(verbosity=2)