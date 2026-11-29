import tkinter as tk
import webbrowser
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
from dataclasses import asdict, replace
from custom_controls import CustomControl, SEVERITIES, MODES, SCOPES, load_controls, save_controls, audit_custom, POLICY_PATH
from auditor import audit, score, export, Finding, RULES, PLATFORM, NSA_URL, CISCO_URL, CIS_URL, XE_URL, NIST_URL, DISCLAIMER, SCORE_LABEL

class App(tk.Tk):
    def __init__(self):
        super().__init__(); self.title('Network Configuration Compliance Auditor'); self.geometry('1200x760'); self.minsize(1050,650)
        self.records=[]; self.configs=[]; self.selected={r.rule for r in RULES}; self.configure(bg='#101827')
        style=ttk.Style(self); style.theme_use('clam'); style.configure('.',font=('Segoe UI',10)); style.configure('Treeview',rowheight=30); style.configure('Treeview.Heading',font=('Segoe UI',10,'bold'))
        tk.Label(self,text='NETWORK / COMPLIANCE AUDITOR',bg='#101827',fg='#e2e8f0',font=('Segoe UI',22,'bold')).pack(anchor='w',padx=24,pady=(20,4))
        tk.Label(self,text='Cisco IOS / IOS XE only  •  Offline',bg='#101827',fg='#94a3b8').pack(anchor='w',padx=25,pady=(0,16))
        self.custom=[]; self.custom_load_failed=False
        try: self.custom=load_controls()
        except (OSError,ValueError,TypeError) as e:
            self.custom_load_failed=True
            messagebox.showwarning('Custom policy could not be loaded',f'{e}\nExisting policy will not be overwritten. Repair or move {POLICY_PATH} and restart.',parent=self)
        self.tabs=ttk.Notebook(self); self.tabs.pack(fill='both',expand=True,padx=24,pady=(0,16))
        audit_tab=ttk.Frame(self.tabs); self.tabs.add(audit_tab,text='Audit dashboard')
        custom_tab=ttk.Frame(self.tabs,padding=16); self.tabs.add(custom_tab,text='Custom Audit Controls')
        bar=ttk.Frame(audit_tab,padding=12); bar.pack(fill='x')
        ttk.Button(bar,text='Select audit controls',command=self.controls).pack(side='left',padx=4)
        self.selection_label=tk.StringVar(value=f'{len(self.selected)} controls selected'); ttk.Label(bar,textvariable=self.selection_label).pack(side='left',padx=6)
        ttk.Button(bar,text='Import configuration files',command=self.load).pack(side='left',padx=4)
        ttk.Button(bar,text='Paste configuration',command=self.paste).pack(side='left',padx=4)
        ttk.Button(bar,text='Load demo',command=self.demo).pack(side='left',padx=4)
        ttk.Button(bar,text='Export report',command=self.save).pack(side='right')
        refs=ttk.Frame(audit_tab,padding=5); refs.pack(fill='x',padx=24,pady=(5,0))
        ttk.Button(refs,text='NSA Network Infrastructure Security Guide (PDF)',command=lambda:webbrowser.open(NSA_URL)).pack(side='left',padx=4)
        ttk.Button(refs,text='Cisco guide',command=lambda:webbrowser.open(CISCO_URL)).pack(side='left',padx=4)
        ttk.Button(refs,text='CIS benchmarks',command=lambda:webbrowser.open(CIS_URL)).pack(side='left',padx=4)
        more=ttk.Frame(audit_tab,padding=4); more.pack(fill='x',padx=24)
        self.platform=tk.StringVar(value=PLATFORM); self.role=tk.StringVar(value='Unknown')
        for label,var,values in [('Platform',self.platform,[PLATFORM,'IOS','IOS XE']),('Device role',self.role,['Unknown','Switch','Router'])]:
            ttk.Label(more,text=label).pack(side='left',padx=4)
            widget=ttk.Combobox(more,textvariable=var,values=values,state='readonly',width=20); widget.pack(side='left',padx=4); widget.bind('<<ComboboxSelected>>',lambda e:self.run_configs(self.configs) if self.configs else None)
        ttk.Label(more,text='Applies to all imported files; Unknown = conservative review').pack(side='left',padx=8)
        ttk.Button(more,text='IOS XE guide',command=lambda:webbrowser.open(XE_URL)).pack(side='right')
        ttk.Button(refs,text='Disclaimer',command=self.show_disclaimer).pack(side='right',padx=4)
        # Reference buttons open the browser only when clicked.
        self.summary=tk.StringVar(value='Import files or paste a configuration to begin.'); tk.Label(audit_tab,textvariable=self.summary,bg='#e2e8f0',fg='#172033',font=('Segoe UI',14,'bold')).pack(anchor='w',padx=24,pady=18)
        filters=ttk.Frame(audit_tab,padding=8); filters.pack(fill='x',padx=24); self.status=tk.StringVar(value='All'); self.severity=tk.StringVar(value='All'); self.search=tk.StringVar()
        for label,var,values in [('Status',self.status,['All','Fail','Review','Pass','N/A']),('Severity',self.severity,['All','Critical','High','Medium','Low','Informational'])]:
            ttk.Label(filters,text=label).pack(side='left',padx=4); ttk.Combobox(filters,textvariable=var,values=values,state='readonly',width=12).pack(side='left',padx=4); var.trace_add('write',self.refresh)
        ttk.Label(filters,text='Search').pack(side='left',padx=8); ttk.Entry(filters,textvariable=self.search).pack(side='left',fill='x',expand=True); self.search.trace_add('write',self.refresh)
        frame=ttk.Frame(audit_tab); frame.pack(fill='both',expand=True,padx=24,pady=8)
        cols=('device','rule','severity','status','description'); self.tree=ttk.Treeview(frame,columns=cols,show='headings',selectmode='browse'); scroll=ttk.Scrollbar(frame,command=self.tree.yview); self.tree.configure(yscrollcommand=scroll.set); scroll.pack(side='right',fill='y'); self.tree.pack(fill='both',expand=True)
        for c,w in zip(cols,[170,85,85,85,500]): self.tree.heading(c,text=c.title()); self.tree.column(c,width=w,stretch=c=='description')
        for tag,color in [('Fail','#fee2e2'),('Review','#fef3c7'),('Pass','#dcfce7'),('N/A','#e2e8f0')]: self.tree.tag_configure(tag,background=color,foreground='#172033')
        self.detail=tk.Text(audit_tab,height=8,wrap='word',bg='#1e293b',fg='#e2e8f0',font=('Segoe UI',11),padx=12,pady=10); self.detail.pack(fill='x',padx=24,pady=(0,20)); self.detail.configure(state='disabled'); self.tree.bind('<<TreeviewSelect>>',self.show_detail)
        self.build_custom_tab(custom_tab)
        self.update_selection_label()
    def show_disclaimer(self):
        dlg=tk.Toplevel(self); dlg.title('Disclaimer'); dlg.geometry('720x440'); dlg.minsize(500,320); dlg.transient(self)
        ttk.Label(dlg,text='Disclaimer',font=('Segoe UI',17,'bold')).pack(anchor='w',padx=18,pady=(16,8))
        body=ttk.Frame(dlg); body.pack(fill='both',expand=True,padx=18,pady=6)
        text=tk.Text(body,wrap='word',font=('Segoe UI',11),padx=10,pady=10)
        scroll=ttk.Scrollbar(body,command=text.yview); text.configure(yscrollcommand=scroll.set); scroll.pack(side='right',fill='y'); text.pack(fill='both',expand=True)
        text.insert('1.0',DISCLAIMER); text.configure(state='disabled')
        ttk.Button(dlg,text='Close',command=dlg.destroy).pack(anchor='e',padx=18,pady=12)
    def update_selection_label(self):
        self.selection_label.set(f'{len(self.selected)} built-in + {sum(c.enabled for c in self.custom)} custom')
    def build_custom_tab(self,tab):
        ttk.Label(tab,text='Custom Audit Controls',font=('Segoe UI',17,'bold')).pack(anchor='w')
        ttk.Label(tab,text='Create multiple local policy checks. Enabled controls run alongside selected built-in controls. Changes save locally and refresh the current audit.',wraplength=1000).pack(anchor='w',pady=(4,12))
        buttons=ttk.Frame(tab); buttons.pack(fill='x',pady=(0,8))
        for text,command in [('Add control',lambda:self.edit_custom()),('Edit selected',self.edit_selected_custom),('Enable / disable',self.toggle_custom),('Delete selected',self.delete_custom)]:
            ttk.Button(buttons,text=text,command=command).pack(side='left',padx=(0,6))
        frame=ttk.Frame(tab); frame.pack(fill='both',expand=True)
        cols=('enabled','name','severity','mode','scope')
        self.custom_tree=ttk.Treeview(frame,columns=cols,show='headings',selectmode='browse')
        scroll=ttk.Scrollbar(frame,command=self.custom_tree.yview); scroll.pack(side='right',fill='y'); self.custom_tree.configure(yscrollcommand=scroll.set); self.custom_tree.pack(fill='both',expand=True)
        for col,width in zip(cols,(85,300,110,190,160)):
            self.custom_tree.heading(col,text=col.title()); self.custom_tree.column(col,width=width,stretch=col=='name')
        self.custom_tree.bind('<Double-1>',lambda e:self.edit_selected_custom())
        ttk.Label(tab,text='Exact commands are matched case-insensitively with normalized whitespace. Manual checks remain Review. Do not put real passwords, keys or community strings in saved policies.',wraplength=1000).pack(anchor='w',pady=10)
        ttk.Label(tab,text=f'Local policy file: {POLICY_PATH}',wraplength=1000).pack(anchor='w')
        self.refresh_custom()
    def refresh_custom(self):
        self.custom_tree.delete(*self.custom_tree.get_children())
        for c in self.custom:
            self.custom_tree.insert('','end',iid=c.rule,values=('Yes' if c.enabled else 'No',c.name,c.severity,c.mode,c.scope))
    def get_custom(self):
        sel=self.custom_tree.selection()
        if not sel:
            messagebox.showinfo('Custom controls','Select a custom control first.',parent=self); return None
        return next(c for c in self.custom if c.rule==sel[0])
    def commit_custom(self,controls):
        if self.custom_load_failed:
            messagebox.showerror('Policy unavailable','Repair or move the unreadable policy file and restart before editing.',parent=self); return False
        try: save_controls(controls)
        except OSError as e:
            messagebox.showerror('Could not save custom controls',str(e),parent=self); return False
        self.custom=controls; self.refresh_custom(); self.update_selection_label()
        if self.configs: self.run_configs(self.configs)
        return True
    def edit_selected_custom(self):
        c=self.get_custom()
        if c: self.edit_custom(c)
    def toggle_custom(self):
        c=self.get_custom()
        if c: self.commit_custom([replace(x,enabled=not x.enabled) if x.rule==c.rule else x for x in self.custom])
    def delete_custom(self):
        c=self.get_custom()
        if c and messagebox.askyesno('Delete custom control',f'Delete {c.name}?',parent=self): self.commit_custom([x for x in self.custom if x.rule!=c.rule])
    def edit_custom(self,control=None):
        dlg=tk.Toplevel(self); dlg.title('Edit custom control' if control else 'Add custom control'); dlg.geometry('700x620'); dlg.minsize(560,550); dlg.transient(self); dlg.grab_set()
        body=ttk.Frame(dlg,padding=16); body.pack(fill='both',expand=True)
        name=tk.StringVar(dlg,value=control.name if control else ''); severity=tk.StringVar(dlg,value=control.severity if control else 'Medium'); mode=tk.StringVar(dlg,value=control.mode if control else MODES[0]); scope=tk.StringVar(dlg,value=control.scope if control else SCOPES[0]); enabled=tk.BooleanVar(dlg,value=control.enabled if control else True)
        for label,var,choices in [('Control name',name,None),('Severity',severity,SEVERITIES),('Audit method',mode,MODES),('Command scope',scope,SCOPES)]:
            ttk.Label(body,text=label).pack(anchor='w',pady=(4,2))
            widget=ttk.Entry(body,textvariable=var) if choices is None else ttk.Combobox(body,textvariable=var,values=choices,state='readonly')
            widget.pack(fill='x')
        ttk.Label(body,text='Configuration commands (one exact command per line; optional for manual review)').pack(anchor='w',pady=(8,2))
        commands=tk.Text(body,height=5,font=('Consolas',10)); commands.pack(fill='both',expand=True); commands.insert('1.0',control.commands if control else '')
        ttk.Label(body,text='Remediation / reviewer instructions (optional)').pack(anchor='w',pady=(8,2))
        remediation=tk.Text(body,height=3,wrap='word'); remediation.pack(fill='x'); remediation.insert('1.0',control.remediation if control else '')
        ttk.Checkbutton(body,text='Enable this control in audits',variable=enabled).pack(anchor='w',pady=8)
        bottom=ttk.Frame(body); bottom.pack(fill='x')
        def submit():
            try: c=CustomControl.create(name.get(),severity.get(),mode.get(),scope.get(),commands.get('1.0','end-1c'),remediation.get('1.0','end-1c'),enabled.get(),control.rule if control else None)
            except ValueError as e: return messagebox.showwarning('Invalid control',str(e),parent=dlg)
            new=[c if x.rule==c.rule else x for x in self.custom] if control else self.custom+[c]
            if self.commit_custom(new): dlg.destroy()
        ttk.Button(bottom,text='Save control',command=submit).pack(side='right'); ttk.Button(bottom,text='Cancel',command=dlg.destroy).pack(side='right',padx=6)
    def controls(self):
        dlg=tk.Toplevel(self); dlg.title('Select Cisco audit controls'); dlg.geometry('860x650'); dlg.minsize(780,480); dlg.transient(self); dlg.grab_set()
        vars={r.rule:tk.BooleanVar(dlg,value=r.rule in self.selected) for r in RULES}
        count=tk.StringVar(dlg)
        def update(*_): count.set(f'{sum(v.get() for v in vars.values())} / {len(RULES)} controls selected')
        for v in vars.values(): v.trace_add('write',update)
        def preset(test):
            for r in RULES: vars[r.rule].set(test(r))
        ttk.Label(dlg,text='Choose the checks to run',font=('Segoe UI',17,'bold')).pack(anchor='w',padx=18,pady=(16,4))
        ttk.Label(dlg,text='Select a source profile, then customize individual controls. Manual checks remain Review.').pack(anchor='w',padx=18,pady=(0,10))
        buttons=ttk.Frame(dlg); buttons.pack(fill='x',padx=18,pady=5)
        for idx,(text,test) in enumerate([('All controls',lambda r:True),('NSA guidance',lambda r:bool(r.nsa)),('Hardening baseline',lambda r:bool(r.baseline)),('Config checks only',lambda r:r.kind not in ('manual','info')),('Cisco guide',lambda r:bool(r.cisco)),('Application additions',lambda r:not (r.nsa or r.baseline or r.cisco)),('Clear all',lambda r:False)]):
            ttk.Button(buttons,text=text,command=lambda t=test:preset(t)).grid(row=idx//4,column=idx%4,sticky='ew',padx=3,pady=2)
        ttk.Label(dlg,text='Cisco guide and framework labels are related references, not formal control mappings.',wraplength=730).pack(anchor='w',padx=18,pady=(2,0))
        ttk.Label(dlg,textvariable=count).pack(anchor='w',padx=18,pady=4)
        tabs=ttk.Notebook(dlg); tabs.pack(fill='both',expand=True,padx=18,pady=6)
        categories=list(dict.fromkeys(r.category for r in RULES))
        short=['Management','AAA','Logging / NTP','Layer 2','Routing','Operational']
        for cat,label in zip(categories,short):
            tab=ttk.Frame(tabs); tabs.add(tab,text=label)
            canvas=tk.Canvas(tab,highlightthickness=0); scroll=ttk.Scrollbar(tab,orient='vertical',command=canvas.yview); canvas.configure(yscrollcommand=scroll.set)
            scroll.pack(side='right',fill='y'); canvas.pack(side='left',fill='both',expand=True)
            inner=ttk.Frame(canvas,padding=8); win=canvas.create_window((0,0),window=inner,anchor='nw')
            inner.bind('<Configure>',lambda e,c=canvas:c.configure(scrollregion=c.bbox('all')))
            canvas.bind('<Configure>',lambda e,c=canvas,w=win:c.itemconfigure(w,width=e.width))
            group=[r for r in RULES if r.category==cat]
            bb=ttk.Frame(inner); bb.pack(fill='x',pady=4)
            ttk.Button(bb,text='Select category',command=lambda g=group:[vars[r.rule].set(True) for r in g]).pack(side='left',padx=4)
            ttk.Button(bb,text='Clear category',command=lambda g=group:[vars[r.rule].set(False) for r in g]).pack(side='left',padx=4)
            for r in group:
                ttk.Checkbutton(inner,text=f'{r.rule}  |  {r.title}  [{r.severity}]'+('  (Manual)' if r.kind=='manual' else '')+('  [Not scored]' if not r.scored else '')+('  [OT caution]' if r.ot else ''),variable=vars[r.rule]).pack(anchor='w',pady=(5,0))
                ttk.Label(inner,text=r.reference,foreground='#52647a',wraplength=730).pack(anchor='w',padx=25,pady=(0,4))
        bottom=ttk.Frame(dlg,padding=10); bottom.pack(fill='x',padx=8)
        def apply():
            chosen={k for k,v in vars.items() if v.get()}
            if not chosen and not any(c.enabled for c in self.custom): return messagebox.showwarning('Select controls','Select at least one built-in or enabled custom control.',parent=dlg)
            changed=chosen!=self.selected; self.selected=chosen; self.update_selection_label(); dlg.destroy()
            if changed and self.configs: self.run_configs(self.configs)
        ttk.Button(bottom,text='Apply selection',command=apply).pack(side='right',padx=6)
        ttk.Button(bottom,text='Cancel',command=dlg.destroy).pack(side='right')
        update()
    def load(self):
        paths=filedialog.askopenfilenames(filetypes=[('Configurations','*.txt *.cfg *.conf *.log'),('All files','*')]);
        if paths: self.run(paths)
    def paste(self):
        dlg=tk.Toplevel(self); dlg.title('Paste Cisco configuration'); dlg.geometry('850x620'); dlg.minsize(600,420); dlg.transient(self); dlg.grab_set()
        ttk.Label(dlg,text='Paste a Cisco IOS / IOS XE configuration',font=('Segoe UI',17,'bold')).pack(anchor='w',padx=18,pady=(16,5))
        ttk.Label(dlg,text='Paste a complete, sanitized show running-config capture. Analysis is local; text stays in memory only.',wraplength=760).pack(anchor='w',padx=18,pady=(0,10))
        namebar=ttk.Frame(dlg); namebar.pack(fill='x',padx=18,pady=(0,8))
        ttk.Label(namebar,text='Device label (optional)').pack(side='left',padx=(0,8)); name=tk.StringVar(dlg)
        ttk.Entry(namebar,textvariable=name,width=35).pack(side='left')
        frame=ttk.Frame(dlg); frame.pack(fill='both',expand=True,padx=18)
        editor=tk.Text(frame,wrap='none',undo=True,font=('Consolas',10)); editor.grid(row=0,column=0,sticky='nsew')
        y=ttk.Scrollbar(frame,orient='vertical',command=editor.yview); y.grid(row=0,column=1,sticky='ns')
        x=ttk.Scrollbar(frame,orient='horizontal',command=editor.xview); x.grid(row=1,column=0,sticky='ew')
        editor.configure(yscrollcommand=y.set,xscrollcommand=x.set); frame.rowconfigure(0,weight=1); frame.columnconfigure(0,weight=1)
        bottom=ttk.Frame(dlg,padding=(18,10)); bottom.pack(fill='x')
        def paste_clipboard():
            try: editor.event_generate('<<Paste>>')
            except tk.TclError: messagebox.showwarning('Clipboard','No text is available on the clipboard.',parent=dlg)
        def submit():
            config=editor.get('1.0','end-1c')
            try: self.validate_config(config)
            except ValueError as e: return messagebox.showwarning('Invalid configuration',str(e),parent=dlg)
            label=name.get().strip() or 'Pasted configuration'
            dlg.destroy(); self.run_configs([(label,config)])
        ttk.Button(bottom,text='Paste from clipboard',command=paste_clipboard).pack(side='left',padx=(0,6))
        ttk.Button(bottom,text='Clear',command=lambda:editor.delete('1.0','end')).pack(side='left')
        ttk.Button(bottom,text='Run audit',command=submit).pack(side='right',padx=(6,0))
        ttk.Button(bottom,text='Cancel',command=dlg.destroy).pack(side='right')
        dlg.bind('<Escape>',lambda e:dlg.destroy()); editor.focus_set()
    @staticmethod
    def validate_config(config):
        if not config.strip(): raise ValueError('Empty configuration. Paste or import configuration text first.')
        if len(config.encode('utf-8'))>10_000_000: raise ValueError('Configuration exceeds 10 MB')
    def demo(self): self.run([Path(__file__).parent/'samples'/'demo.cfg'])
    def run(self,paths,platform=None):
        configs=[]; errors=[]
        for p in paths:
            try:
                p=Path(p)
                if p.stat().st_size>10_000_000: raise ValueError('File exceeds 10 MB')
                config=p.read_text(encoding='utf-8-sig',errors='replace'); self.validate_config(config)
                configs.append((p.name,config))
            except Exception as e: errors.append(f'{p}: {e}')
        if configs: self.run_configs(configs)
        if errors: messagebox.showwarning('Import issues','\n'.join(errors),parent=self)
    def run_configs(self,configs):
        self.configs=list(configs); self.records=[]; errors=[]
        for label,config in self.configs:
            try:
                self.validate_config(config)
                self.records.extend(dict(device=label,platform=self.platform.get(),**asdict(r)) for r in audit(config,self.platform.get(),selected=self.selected,device_role=self.role.get())+audit_custom(config,self.custom))
            except Exception as e: errors.append(f'{label}: {e}')
        rows=[Finding(**{k:v for k,v in r.items() if k not in ('device','platform')}) for r in self.records]; s=score(rows); counts={k:sum(r.status==k for r in rows) for k in ('Pass','Fail','Review','N/A')}; self.summary.set(f'{SCORE_LABEL}: {s if s is not None else "N/A"}{"%" if s is not None else ""}   |   Pass: {counts["Pass"]}   |   Fail: {counts["Fail"]}   |   Review: {counts["Review"]}   |   N/A: {counts["N/A"]}   |   Scored: {sum(r.scored and r.severity!="Informational" and r.status in ("Pass","Fail") for r in rows)}/{len(rows)}'); self.refresh()
        if errors: messagebox.showwarning('Audit issues','\n'.join(errors),parent=self)
    def refresh(self,*args):
        self.tree.delete(*self.tree.get_children()); self.detail.configure(state='normal'); self.detail.delete('1.0','end'); self.detail.configure(state='disabled'); q=self.search.get().lower()
        for i,r in enumerate(self.records):
            if self.status.get() not in ('All',r['status']) or self.severity.get() not in ('All',r['severity']) or q not in ' '.join(map(str,r.values())).lower(): continue
            self.tree.insert('', 'end',iid=str(i),values=[r[k] for k in ('device','rule','severity','status','description')],tags=(r['status'],))
    def show_detail(self,event=None):
        sel=self.tree.selection()
        if not sel:return
        r=self.records[int(sel[0])]; self.detail.configure(state='normal'); self.detail.delete('1.0','end'); self.detail.insert('end',f"{r['rule']} | {r['status']} | {r['platform']}\n{r['description']}\nEvidence: {r['evidence']}\nReference: {r['reference']}\nRole: {r['evaluated_role']} | Scored: {r['scored']} | OT caution: {r['ot_caution']}\nRecommended action: {r['remediation']}\nValidate against platform documentation and local policy before applying changes."); self.detail.configure(state='disabled')
    def save(self):
        if not self.records: return messagebox.showinfo('Export','Run an audit first.')
        p=filedialog.asksaveasfilename(defaultextension='.html',filetypes=[('HTML report','*.html'),('CSV report','*.csv'),('JSON report','*.json')]);
        if p:
            try: export(p,self.records); messagebox.showinfo('Export','Report saved.')
            except Exception as e: messagebox.showerror('Export failed',str(e))
if __name__=='__main__': App().mainloop()
