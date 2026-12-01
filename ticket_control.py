"""
TICKET CONTROL - Gerenciador de Tickets de TI
Versao 2.0 | Projeto Integrador - UNISA

Requisitos: Python 3.9 ou superior.
Dependencias: somente bibliotecas padrao do Python (tkinter, sqlite3 etc.).

Execucao:
    python ticket_control.py

Na primeira execucao, o sistema solicita a criacao do primeiro usuario administrador.
O banco de dados ticket_control.db e criado automaticamente na mesma pasta.
"""

import csv
import hashlib
import hmac
import os
import secrets
import sqlite3
import tkinter as tk
from datetime import datetime
from tkinter import ttk, messagebox, filedialog

APP_NAME = "TICKET CONTROL"
DB_NAME = "ticket_control.db"
BG = "#F3F6FA"
NAVY = "#172B4D"
NAVY_LIGHT = "#233A5D"
BLUE = "#2878C7"
TEXT = "#203047"
MUTED = "#68778D"
WHITE = "#FFFFFF"
BORDER = "#DCE4EE"
GREEN = "#18865B"
ORANGE = "#C77A16"
RED = "#C44747"

STATUSES = ["Aberto", "Em andamento", "Aguardando", "Concluído", "Cancelado"]
PRIORITIES = ["Baixa", "Média", "Alta", "Crítica"]
CATEGORIES = ["Hardware", "Software", "Acesso", "Rede", "Sistemas", "Infraestrutura", "Outros"]
ROLES = ["Administrador", "Operador"]


def now_text():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 250_000)
    return salt.hex(), digest.hex()


def verify_password(password, salt_hex, digest_hex):
    salt = bytes.fromhex(salt_hex)
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 250_000)
    return hmac.compare_digest(candidate.hex(), digest_hex)


class Database:
    def __init__(self):
        self.conn = sqlite3.connect(DB_NAME)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.create_tables()

    def create_tables(self):
        self.conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            full_name TEXT NOT NULL,
            salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('Administrador','Operador')),
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            category TEXT NOT NULL,
            priority TEXT NOT NULL,
            requester TEXT NOT NULL,
            assignee_id INTEGER,
            status TEXT NOT NULL,
            created_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(assignee_id) REFERENCES users(id),
            FOREIGN KEY(created_by) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ticket_id INTEGER,
            user_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            field_name TEXT,
            old_value TEXT,
            new_value TEXT,
            details TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(ticket_id) REFERENCES tickets(id),
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS ticket_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ticket_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            note TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(ticket_id) REFERENCES tickets(id),
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS access_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT NOT NULL,
            event TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        """)
        self.conn.commit()

    def user_count(self):
        return self.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def create_user(self, username, full_name, password, role):
        salt, digest = hash_password(password)
        cur = self.conn.execute(
            "INSERT INTO users(username,full_name,salt,password_hash,role,created_at) VALUES(?,?,?,?,?,?)",
            (username.strip(), full_name.strip(), salt, digest, role, now_text()))
        self.conn.commit()
        return cur.lastrowid

    def authenticate(self, username, password):
        row = self.conn.execute(
            "SELECT * FROM users WHERE username=? COLLATE NOCASE", (username.strip(),)
        ).fetchone()
        if not row or not row["active"]:
            self.log_access(row["id"] if row else None, username.strip(), "Falha de login")
            return None
        if verify_password(password, row["salt"], row["password_hash"]):
            self.log_access(row["id"], row["username"], "Login realizado")
            return row
        self.log_access(row["id"], row["username"], "Falha de login")
        return None

    def log_access(self, user_id, username, event):
        self.conn.execute(
            "INSERT INTO access_log(user_id,username,event,created_at) VALUES(?,?,?,?)",
            (user_id, username or "(vazio)", event, now_text()))
        self.conn.commit()

    def add_history(self, ticket_id, user_id, action, field=None, old=None, new=None, details=None):
        self.conn.execute(
            """INSERT INTO history(ticket_id,user_id,action,field_name,old_value,new_value,details,created_at)
               VALUES(?,?,?,?,?,?,?,?)""",
            (ticket_id, user_id, action, field, old, new, details, now_text()))

    def active_users(self):
        return self.conn.execute(
            "SELECT id,username,full_name,role FROM users WHERE active=1 ORDER BY full_name"
        ).fetchall()

    def all_users(self):
        return self.conn.execute(
            "SELECT id,username,full_name,role,active,created_at FROM users ORDER BY full_name"
        ).fetchall()

    def ticket_rows(self, search="", status="Todos"):
        sql = """SELECT t.*, u.full_name AS assignee_name, c.full_name AS creator_name
                 FROM tickets t LEFT JOIN users u ON t.assignee_id=u.id
                 JOIN users c ON t.created_by=c.id WHERE 1=1"""
        args = []
        if search.strip():
            term = f"%{search.strip()}%"
            sql += " AND (CAST(t.id AS TEXT) LIKE ? OR t.title LIKE ? OR t.requester LIKE ? OR t.category LIKE ?)"
            args.extend([term, term, term, term])
        if status != "Todos":
            sql += " AND t.status=?"
            args.append(status)
        sql += " ORDER BY t.updated_at DESC"
        return self.conn.execute(sql, args).fetchall()

    def ticket_by_id(self, ticket_id):
        return self.conn.execute(
            """SELECT t.*, u.full_name AS assignee_name FROM tickets t
               LEFT JOIN users u ON t.assignee_id=u.id WHERE t.id=?""", (ticket_id,)
        ).fetchone()

    def create_ticket(self, data, user_id):
        timestamp = now_text()
        cur = self.conn.execute(
            """INSERT INTO tickets(title,description,category,priority,requester,assignee_id,status,
               created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (data["title"], data["description"], data["category"], data["priority"],
             data["requester"], data["assignee_id"], "Aberto", user_id, timestamp, timestamp))
        ticket_id = cur.lastrowid
        self.add_history(ticket_id, user_id, "Criação", details="Ticket criado.")
        self.conn.commit()
        return ticket_id

    def update_ticket(self, ticket_id, data, user_id):
        old = self.ticket_by_id(ticket_id)
        if not old:
            raise ValueError("Ticket não encontrado.")
        # A descrição original é imutável após a abertura do chamado.
        fields = [
            ("title", "Título"), ("category", "Categoria"),
            ("priority", "Prioridade"), ("requester", "Solicitante"),
            ("assignee_id", "Responsável"), ("status", "Status")
        ]
        changes = []
        for key, label in fields:
            before = old[key]
            after = data[key]
            if str(before if before is not None else "") != str(after if after is not None else ""):
                if key == "assignee_id":
                    before_row = self.conn.execute("SELECT full_name FROM users WHERE id=?", (before,)).fetchone() if before else None
                    after_row = self.conn.execute("SELECT full_name FROM users WHERE id=?", (after,)).fetchone() if after else None
                    before_text = before_row["full_name"] if before_row else "Não atribuído"
                    after_text = after_row["full_name"] if after_row else "Não atribuído"
                else:
                    before_text, after_text = str(before or ""), str(after or "")
                changes.append((key, label, before_text, after_text))
        if not changes:
            return 0
        self.conn.execute(
            """UPDATE tickets SET title=?,category=?,priority=?,requester=?,
               assignee_id=?,status=?,updated_at=? WHERE id=?""",
            (data["title"], data["category"], data["priority"],
             data["requester"], data["assignee_id"], data["status"], now_text(), ticket_id))
        for key, label, before_text, after_text in changes:
            self.add_history(ticket_id, user_id, "Alteração", label, before_text, after_text)
        self.conn.commit()
        return len(changes)

    def add_ticket_note(self, ticket_id, user_id, note):
        note = note.strip()
        if not note:
            return False
        timestamp = now_text()
        self.conn.execute(
            "INSERT INTO ticket_notes(ticket_id,user_id,note,created_at) VALUES(?,?,?,?)",
            (ticket_id, user_id, note, timestamp))
        self.add_history(ticket_id, user_id, "Anotação adicionada", details=note)
        self.conn.execute("UPDATE tickets SET updated_at=? WHERE id=?", (timestamp, ticket_id))
        self.conn.commit()
        return True

    def ticket_notes(self, ticket_id):
        return self.conn.execute(
            """SELECT n.*, u.full_name FROM ticket_notes n
               JOIN users u ON u.id=n.user_id WHERE n.ticket_id=? ORDER BY n.id DESC""",
            (ticket_id,)).fetchall()

    def history_rows(self, ticket_id=None):
        sql = """SELECT h.*, u.full_name, t.title FROM history h
                 JOIN users u ON h.user_id=u.id LEFT JOIN tickets t ON h.ticket_id=t.id"""
        args = []
        if ticket_id:
            sql += " WHERE h.ticket_id=?"
            args.append(ticket_id)
        sql += " ORDER BY h.id DESC LIMIT 1000"
        return self.conn.execute(sql, args).fetchall()

    def access_rows(self):
        return self.conn.execute(
            """SELECT a.*, COALESCE(u.full_name,a.username) AS full_name
               FROM access_log a LEFT JOIN users u ON a.user_id=u.id
               ORDER BY a.id DESC LIMIT 500"""
        ).fetchall()

    def dashboard_counts(self):
        total = self.conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
        result = {s: 0 for s in STATUSES}
        for row in self.conn.execute("SELECT status,COUNT(*) AS n FROM tickets GROUP BY status"):
            result[row["status"]] = row["n"]
        return total, result

    def report_rows(self):
        return self.conn.execute(
            """SELECT id,title,category,priority,status,requester,
               COALESCE((SELECT full_name FROM users WHERE id=assignee_id),'Não atribuído') AS assignee,
               created_at,updated_at FROM tickets ORDER BY id DESC"""
        ).fetchall()

    def set_user_active(self, user_id, active):
        self.conn.execute("UPDATE users SET active=? WHERE id=?", (active, user_id))
        self.conn.commit()

    def change_password(self, user_id, password):
        salt, digest = hash_password(password)
        self.conn.execute("UPDATE users SET salt=?,password_hash=? WHERE id=?", (salt,digest,user_id))
        self.conn.commit()

    def close(self):
        self.conn.close()


class TicketDialog(tk.Toplevel):
    def __init__(self, parent, db, current_user, ticket=None):
        super().__init__(parent)
        self.db = db
        self.current_user = current_user
        self.ticket = ticket
        self.result = None
        self.title("Novo chamado" if ticket is None else f"Chamado #{ticket['id']}")
        self.configure(bg=BG)
        self.resizable(True, True)
        self.transient(parent)
        self.grab_set()
        self.minsize(700, 650)

        self.vars = {
            "title": tk.StringVar(value=ticket["title"] if ticket else ""),
            "requester": tk.StringVar(value=ticket["requester"] if ticket else ""),
            "category": tk.StringVar(value=ticket["category"] if ticket else CATEGORIES[0]),
            "priority": tk.StringVar(value=ticket["priority"] if ticket else "Média"),
            "status": tk.StringVar(value=ticket["status"] if ticket else "Aberto"),
            "assignee": tk.StringVar()
        }
        self.users = db.active_users()
        self.user_map = {u["full_name"]: u["id"] for u in self.users}
        current_assignee = ticket["assignee_id"] if ticket else current_user["id"]
        selected_name = next((u["full_name"] for u in self.users if u["id"] == current_assignee), "")
        self.vars["assignee"].set(selected_name)

        outer = ttk.Frame(self, padding=20)
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(1, weight=1)
        outer.rowconfigure(9, weight=1)
        ttk.Label(outer, text="INFORMAÇÕES DO CHAMADO", style="Section.TLabel").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 12))
        self.add_entry(outer, "Título *", "title", 1)
        self.add_entry(outer, "Solicitante *", "requester", 2)
        self.add_combo(outer, "Categoria", "category", CATEGORIES, 3)
        self.add_combo(outer, "Prioridade", "priority", PRIORITIES, 4)
        self.add_combo(outer, "Responsável", "assignee", list(self.user_map), 5)
        self.add_combo(outer, "Status", "status", STATUSES if ticket else ["Aberto"], 6)

        ttk.Label(outer, text="Descrição original *", style="Field.TLabel").grid(
            row=7, column=0, sticky="nw", pady=7)
        self.description = tk.Text(outer, width=60, height=4, wrap="word", font=("Segoe UI", 9),
                                   relief="solid", bd=1, highlightthickness=1, highlightbackground=BORDER)
        self.description.grid(row=7, column=1, sticky="nsew", pady=7)
        if ticket:
            self.description.insert("1.0", ticket["description"])
            self.description.configure(state="disabled", bg="#EEF2F6", fg=MUTED)

        if ticket:
            ttk.Label(outer, text="Anotações anteriores", style="Field.TLabel").grid(
                row=8, column=0, sticky="nw", pady=7)
            self.notes_history = tk.Text(outer, width=60, height=5, wrap="word", font=("Segoe UI", 9),
                                         relief="solid", bd=1, state="disabled", bg="#F8FAFC")
            self.notes_history.grid(row=8, column=1, sticky="nsew", pady=7)
            self.refresh_notes()
            ttk.Label(outer, text="Nova anotação", style="Field.TLabel").grid(
                row=9, column=0, sticky="nw", pady=7)
            self.new_note = tk.Text(outer, width=60, height=4, wrap="word", font=("Segoe UI", 9),
                                    relief="solid", bd=1, highlightthickness=1, highlightbackground=BORDER)
            self.new_note.grid(row=9, column=1, sticky="nsew", pady=7)
            ttk.Label(outer, text="As anotações são adicionadas ao histórico; não substituem as anteriores.",
                      style="Sub.TLabel").grid(row=10, column=1, sticky="w")
        else:
            ttk.Label(outer, text="Anotações poderão ser incluídas após a abertura do chamado.",
                      style="Sub.TLabel").grid(row=8, column=1, sticky="w", pady=5)

        buttons = ttk.Frame(outer)
        buttons.grid(row=11, column=0, columnspan=2, sticky="e", pady=(14, 0))
        ttk.Button(buttons, text="Cancelar", command=self.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(buttons, text="Salvar alterações" if ticket else "Abrir chamado",
                   style="Accent.TButton", command=self.save).pack(side="right")
        self.bind("<Escape>", lambda e: self.destroy())
        self.geometry("820x760+%d+%d" % (parent.winfo_rootx()+50, parent.winfo_rooty()+30))

    def refresh_notes(self):
        self.notes_history.configure(state="normal")
        self.notes_history.delete("1.0", "end")
        rows = self.db.ticket_notes(self.ticket["id"])
        if not rows:
            self.notes_history.insert("end", "Nenhuma anotação registrada.")
        else:
            for row in reversed(rows):
                self.notes_history.insert("end", f"[{row['created_at']}] {row['full_name']}:\n{row['note']}\n\n")
        self.notes_history.configure(state="disabled")

    def add_entry(self, frame, label, key, row):
        ttk.Label(frame, text=label, style="Field.TLabel").grid(row=row, column=0, sticky="w", pady=7)
        ttk.Entry(frame, textvariable=self.vars[key], width=52).grid(row=row, column=1, sticky="ew", pady=7)

    def add_combo(self, frame, label, key, values, row):
        ttk.Label(frame, text=label, style="Field.TLabel").grid(row=row, column=0, sticky="w", pady=7)
        ttk.Combobox(frame, textvariable=self.vars[key], values=values, state="readonly", width=49).grid(
            row=row, column=1, sticky="ew", pady=7)

    def save(self):
        title = self.vars["title"].get().strip()
        requester = self.vars["requester"].get().strip()
        description = self.ticket["description"] if self.ticket else self.description.get("1.0", "end").strip()
        assignee_name = self.vars["assignee"].get()
        if not title or not requester or not description:
            messagebox.showwarning("Campos obrigatórios", "Preencha título, solicitante e descrição.", parent=self)
            return
        data = {
            "title": title, "requester": requester, "description": description,
            "category": self.vars["category"].get(), "priority": self.vars["priority"].get(),
            "status": self.vars["status"].get(), "assignee_id": self.user_map.get(assignee_name)
        }
        try:
            if self.ticket:
                self.db.update_ticket(self.ticket["id"], data, self.current_user["id"])
                note = self.new_note.get("1.0", "end").strip()
                if note:
                    self.db.add_ticket_note(self.ticket["id"], self.current_user["id"], note)
                self.result = self.ticket["id"]
            else:
                self.result = self.db.create_ticket(data, self.current_user["id"])
            self.destroy()
        except Exception as exc:
            messagebox.showerror("Erro ao salvar", str(exc), parent=self)


class TicketControlApp:
    def __init__(self, root, db, user):
        self.root = root
        self.db = db
        self.user = user
        self.is_admin = user["role"] == "Administrador"
        self.root.title(f"{APP_NAME} | Gestão de Serviços de TI")
        self.root.geometry("1280x820")
        self.root.minsize(1100, 700)
        self.root.configure(bg=BG)
        self.root.protocol("WM_DELETE_WINDOW", self.block_window_close)
        self.setup_styles()
        self.build_shell()
        self.show_page("Dashboard")

    def setup_styles(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", font=("Segoe UI", 9))
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=TEXT)
        style.configure("Title.TLabel", font=("Segoe UI", 20, "bold"), foreground=NAVY, background=BG)
        style.configure("Sub.TLabel", font=("Segoe UI", 9), foreground=MUTED, background=BG)
        style.configure("Section.TLabel", font=("Segoe UI", 10, "bold"), foreground=NAVY, background=BG)
        style.configure("Field.TLabel", font=("Segoe UI", 9, "bold"), foreground=TEXT, background=BG)
        style.configure("Accent.TButton", background=BLUE, foreground=WHITE, padding=(13,8), borderwidth=0)
        style.map("Accent.TButton", background=[("active","#1F66AA")])
        style.configure("TButton", padding=(10,6))
        style.configure("Treeview", rowheight=29, font=("Segoe UI",9), background=WHITE,
                        fieldbackground=WHITE, foreground=TEXT, bordercolor=BORDER)
        style.configure("Treeview.Heading", font=("Segoe UI",9,"bold"), background="#E9EFF6", foreground=NAVY, padding=8)
        style.map("Treeview", background=[("selected","#D8E9FA")], foreground=[("selected",NAVY)])
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", padding=(14,8), font=("Segoe UI",9,"bold"))

    def build_shell(self):
        header = tk.Frame(self.root,bg=NAVY,height=66)
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Label(header,text="▦  TICKET CONTROL",bg=NAVY,fg=WHITE,font=("Segoe UI",16,"bold")).pack(side="left",padx=22)
        tk.Label(header,text="GESTÃO DE SERVIÇOS DE TI",bg=NAVY,fg="#BFD0E5",font=("Segoe UI",8,"bold")).pack(side="left",padx=8,pady=(7,0))
        user_box = tk.Frame(header,bg=NAVY)
        user_box.pack(side="right",padx=20)
        tk.Label(user_box,text=self.user["full_name"],bg=NAVY,fg=WHITE,font=("Segoe UI",9,"bold")).pack(anchor="e")
        tk.Label(user_box,text=self.user["role"],bg=NAVY,fg="#BFD0E5",font=("Segoe UI",8)).pack(anchor="e")
        self.logout_button = tk.Button(
            user_box, text="↪  FAZER LOGOUT", command=self.logout,
            bg="#DCE9F7", fg=NAVY, activebackground="#C5D9EF", activeforeground=NAVY,
            font=("Segoe UI", 9, "bold"), relief="flat", bd=0, padx=16, pady=7,
            cursor="hand2", compound="left")
        self.logout_button.pack(anchor="e", pady=(6, 0))

        body = tk.Frame(self.root,bg=BG)
        body.pack(fill="both",expand=True)
        self.sidebar = tk.Frame(body,bg=NAVY_LIGHT,width=205)
        self.sidebar.pack(side="left",fill="y")
        self.sidebar.pack_propagate(False)
        tk.Label(self.sidebar,text="MENU PRINCIPAL",bg=NAVY_LIGHT,fg="#AFC2DB",
                 font=("Segoe UI",8,"bold")).pack(anchor="w",padx=18,pady=(22,12))
        self.nav_buttons = {}
        navs = [("Dashboard","▦"),("Tickets","▤"),("Histórico","◷"),("Relatórios","▥")]
        if self.is_admin:
            navs.append(("Usuários","♙"))
        for name, symbol in navs:
            btn = tk.Button(self.sidebar,text=f"  {symbol}   {name}",anchor="w",bg=NAVY_LIGHT,fg=WHITE,
                            activebackground="#35547D",activeforeground=WHITE,relief="flat",bd=0,
                            font=("Segoe UI",10),padx=12,pady=12,command=lambda n=name:self.show_page(n))
            btn.pack(fill="x",padx=8,pady=2)
            self.nav_buttons[name] = btn
        tk.Label(self.sidebar,text="VERSÃO 1.0",bg=NAVY_LIGHT,fg="#AFC2DB",
                 font=("Segoe UI",8)).pack(side="bottom",anchor="w",padx=18,pady=18)
        self.content = tk.Frame(body,bg=BG)
        self.content.pack(side="left",fill="both",expand=True,padx=24,pady=22)

    def clear_content(self):
        for child in self.content.winfo_children():
            child.destroy()

    def show_page(self, page):
        self.current_page = page
        self.clear_content()
        for name, btn in self.nav_buttons.items():
            btn.configure(bg="#35547D" if name == page else NAVY_LIGHT)
        if page == "Dashboard":
            self.page_dashboard()
        elif page == "Tickets":
            self.page_tickets()
        elif page == "Histórico":
            self.page_history()
        elif page == "Relatórios":
            self.page_reports()
        elif page == "Usuários" and self.is_admin:
            self.page_users()

    def page_heading(self, title, subtitle):
        ttk.Label(self.content,text=title,style="Title.TLabel").pack(anchor="w")
        ttk.Label(self.content,text=subtitle,style="Sub.TLabel").pack(anchor="w",pady=(3,18))

    def make_tree(self, parent, columns, headings, widths=None, height=13):
        frame = ttk.Frame(parent)
        frame.pack(fill="both",expand=True)
        tree = ttk.Treeview(frame,columns=columns,show="headings",height=height)
        for i,col in enumerate(columns):
            tree.heading(col,text=headings[i])
            tree.column(col,width=(widths[i] if widths else 120),anchor="w")
        vs = ttk.Scrollbar(frame,orient="vertical",command=tree.yview)
        hs = ttk.Scrollbar(frame,orient="horizontal",command=tree.xview)
        tree.configure(yscrollcommand=vs.set,xscrollcommand=hs.set)
        tree.grid(row=0,column=0,sticky="nsew")
        vs.grid(row=0,column=1,sticky="ns")
        hs.grid(row=1,column=0,sticky="ew")
        frame.rowconfigure(0,weight=1)
        frame.columnconfigure(0,weight=1)
        return tree

    def page_dashboard(self):
        self.page_heading("Dashboard","Visão geral das solicitações e do atendimento de TI.")
        total, counts = self.db.dashboard_counts()
        cards = tk.Frame(self.content,bg=BG)
        cards.pack(fill="x",pady=(0,18))
        metrics = [("TOTAL DE TICKETS",total,BLUE),("ABERTOS",counts["Aberto"],RED),
                   ("EM ANDAMENTO",counts["Em andamento"],ORANGE),("CONCLUÍDOS",counts["Concluído"],GREEN)]
        for label,value,color in metrics:
            card = tk.Frame(cards,bg=WHITE,highlightbackground=BORDER,highlightthickness=1,padx=17,pady=13)
            card.pack(side="left",fill="both",expand=True,padx=(0,10))
            tk.Label(card,text=label,bg=WHITE,fg=MUTED,font=("Segoe UI",8,"bold")).pack(anchor="w")
            tk.Label(card,text=str(value),bg=WHITE,fg=color,font=("Segoe UI",23,"bold")).pack(anchor="w",pady=(5,0))
        ttk.Label(self.content,text="Distribuição por status",style="Section.TLabel").pack(anchor="w",pady=(2,10))
        for status in STATUSES:
            row = tk.Frame(self.content,bg=BG)
            row.pack(fill="x",pady=5)
            tk.Label(row,text=status,width=17,anchor="w",bg=BG,fg=TEXT,font=("Segoe UI",9)).pack(side="left")
            bar_bg = tk.Frame(row,bg="#E3EAF2",height=13)
            bar_bg.pack(side="left",fill="x",expand=True,padx=8)
            bar_bg.pack_propagate(False)
            amount = counts.get(status,0)
            fraction = amount / max(total,1)
            color = {"Aberto":RED,"Em andamento":BLUE,"Aguardando":ORANGE,"Concluído":GREEN,"Cancelado":MUTED}[status]
            tk.Frame(bar_bg,bg=color,width=max(2,int(420*fraction))).pack(side="left",fill="y")
            tk.Label(row,text=str(amount),width=5,anchor="e",bg=BG,fg=MUTED).pack(side="right")
        ttk.Label(self.content,text="Atalhos",style="Section.TLabel").pack(anchor="w",pady=(24,9))
        shortcuts = ttk.Frame(self.content)
        shortcuts.pack(anchor="w")
        ttk.Button(shortcuts,text="+ Novo ticket",style="Accent.TButton",command=self.new_ticket).pack(side="left",padx=(0,8))
        ttk.Button(shortcuts,text="Consultar tickets",command=lambda:self.show_page("Tickets")).pack(side="left")

    def page_tickets(self):
        self.page_heading("Tickets","Cadastre, consulte e atualize as solicitações de TI.")
        toolbar = ttk.Frame(self.content)
        toolbar.pack(fill="x",pady=(0,12))
        self.ticket_search = tk.StringVar()
        self.ticket_status = tk.StringVar(value="Todos")
        ttk.Label(toolbar,text="Pesquisar:").pack(side="left")
        entry = ttk.Entry(toolbar,textvariable=self.ticket_search,width=28)
        entry.pack(side="left",padx=7)
        entry.bind("<Return>",lambda e:self.refresh_tickets())
        ttk.Combobox(toolbar,textvariable=self.ticket_status,values=["Todos"]+STATUSES,state="readonly",width=17).pack(side="left",padx=5)
        ttk.Button(toolbar,text="Filtrar",command=self.refresh_tickets).pack(side="left",padx=5)
        ttk.Button(toolbar,text="+ Novo ticket",style="Accent.TButton",command=self.new_ticket).pack(side="right")
        self.ticket_tree = self.make_tree(self.content,
            ("id","title","category","priority","status","requester","assignee","updated"),
            ("ID","Título","Categoria","Prioridade","Status","Solicitante","Responsável","Atualizado"),
            (60,230,115,85,115,130,145,145),height=15)
        self.ticket_tree.bind("<Double-1>",lambda e:self.edit_selected_ticket())
        actions = ttk.Frame(self.content)
        actions.pack(fill="x",pady=10)
        ttk.Button(actions,text="Abrir / editar selecionado",command=self.edit_selected_ticket).pack(side="left")
        ttk.Button(actions,text="Ver histórico",command=self.history_selected).pack(side="left",padx=8)
        self.refresh_tickets()

    def refresh_tickets(self):
        if not hasattr(self,"ticket_tree") or not self.ticket_tree.winfo_exists():
            return
        for item in self.ticket_tree.get_children():
            self.ticket_tree.delete(item)
        rows = self.db.ticket_rows(self.ticket_search.get(),self.ticket_status.get())
        for r in rows:
            self.ticket_tree.insert("", "end", values=(r["id"],r["title"],r["category"],r["priority"],
                r["status"],r["requester"],r["assignee_name"] or "Não atribuído",r["updated_at"]))

    def selected_ticket_id(self):
        selection = self.ticket_tree.selection()
        if not selection:
            messagebox.showinfo("Seleção necessária","Selecione um ticket na tabela.")
            return None
        return int(self.ticket_tree.item(selection[0],"values")[0])

    def new_ticket(self):
        dialog = TicketDialog(self.root,self.db,self.user)
        self.root.wait_window(dialog)
        if dialog.result:
            messagebox.showinfo("Ticket criado",f"Ticket #{dialog.result} criado com sucesso.")
            self.show_page("Tickets")

    def edit_selected_ticket(self):
        ticket_id = self.selected_ticket_id()
        if ticket_id is None:
            return
        ticket = self.db.ticket_by_id(ticket_id)
        dialog = TicketDialog(self.root,self.db,self.user,ticket)
        self.root.wait_window(dialog)
        self.refresh_tickets()

    def history_selected(self):
        ticket_id = self.selected_ticket_id()
        if ticket_id:
            self.show_page("Histórico")
            self.history_filter.set(str(ticket_id))
            self.refresh_history()

    def page_history(self):
        self.page_heading("Histórico e auditoria","Consulte as movimentações registradas durante o ciclo de vida dos tickets.")
        toolbar = ttk.Frame(self.content)
        toolbar.pack(fill="x",pady=(0,12))
        self.history_filter = tk.StringVar()
        ttk.Label(toolbar,text="Número do ticket (opcional):").pack(side="left")
        ttk.Entry(toolbar,textvariable=self.history_filter,width=18).pack(side="left",padx=8)
        ttk.Button(toolbar,text="Consultar",command=self.refresh_history).pack(side="left")
        ttk.Button(toolbar,text="Todos",command=lambda:(self.history_filter.set(""),self.refresh_history())).pack(side="left",padx=6)
        self.history_tree = self.make_tree(self.content,
            ("date","ticket","action","field","old","new","user"),
            ("Data e hora","Ticket","Ação","Campo","Valor anterior","Novo valor","Responsável"),
            (145,75,95,110,160,160,150),height=16)
        self.refresh_history()

    def refresh_history(self):
        if not hasattr(self,"history_tree") or not self.history_tree.winfo_exists():
            return
        for item in self.history_tree.get_children():
            self.history_tree.delete(item)
        value = self.history_filter.get().strip()
        if value and not value.isdigit():
            messagebox.showwarning("Filtro inválido","Informe um número de ticket válido.")
            return
        for r in self.db.history_rows(int(value) if value else None):
            self.history_tree.insert("", "end", values=(r["created_at"],f"#{r['ticket_id']}" if r["ticket_id"] else "-",
                r["action"],r["field_name"] or "-",r["old_value"] or "-",r["new_value"] or "-",
                r["full_name"]))

    def page_reports(self):
        self.page_heading("Relatórios gerenciais","Indicadores consolidados para acompanhamento operacional.")
        total, counts = self.db.dashboard_counts()
        box = ttk.LabelFrame(self.content,text="Resumo por status",padding=15)
        box.pack(fill="x",pady=(0,14))
        for status in STATUSES:
            ttk.Label(box,text=f"{status}:  {counts.get(status,0)}").pack(anchor="w",pady=3)
        ttk.Label(self.content,text=f"Total geral de tickets: {total}",style="Section.TLabel").pack(anchor="w",pady=8)
        ttk.Label(self.content,text="Exportação",style="Section.TLabel").pack(anchor="w",pady=(12,6))
        ttk.Label(self.content,text="Exporte os registros de tickets em CSV para análise em planilhas.").pack(anchor="w",pady=(0,10))
        ttk.Button(self.content,text="Exportar relatório CSV",style="Accent.TButton",command=self.export_report).pack(anchor="w")
        ttk.Label(self.content,text="O arquivo inclui ID, título, categoria, prioridade, status, solicitante, responsável e datas.",
                  style="Sub.TLabel",wraplength=750).pack(anchor="w",pady=10)

    def export_report(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv",filetypes=[("Arquivo CSV","*.csv")],
                                            initialfile="relatorio_tickets.csv")
        if not path:
            return
        rows = self.db.report_rows()
        try:
            with open(path,"w",newline="",encoding="utf-8-sig") as file:
                writer = csv.writer(file,delimiter=";")
                writer.writerow(["ID","Título","Categoria","Prioridade","Status","Solicitante","Responsável","Abertura","Atualização"])
                for r in rows:
                    writer.writerow([r["id"],r["title"],r["category"],r["priority"],r["status"],
                                     r["requester"],r["assignee"],r["created_at"],r["updated_at"]])
            messagebox.showinfo("Exportação concluída",f"Relatório salvo em:\n{path}")
        except Exception as exc:
            messagebox.showerror("Erro na exportação",str(exc))

    def page_users(self):
        self.page_heading("Usuários e permissões","Gerencie as contas individuais e os perfis de acesso.")
        toolbar = ttk.Frame(self.content)
        toolbar.pack(fill="x",pady=(0,12))
        ttk.Button(toolbar,text="+ Novo usuário",style="Accent.TButton",command=self.add_user).pack(side="left")
        ttk.Button(toolbar,text="Ativar / desativar selecionado",command=self.toggle_user).pack(side="left",padx=8)
        self.user_tree = self.make_tree(self.content,
            ("id","username","name","role","active","created"),
            ("ID","Login","Nome completo","Perfil","Ativo","Criado em"),
            (55,140,230,130,75,160),height=16)
        self.refresh_users()

    def refresh_users(self):
        if not hasattr(self,"user_tree") or not self.user_tree.winfo_exists():
            return
        for item in self.user_tree.get_children():
            self.user_tree.delete(item)
        for r in self.db.all_users():
            self.user_tree.insert("", "end", values=(r["id"],r["username"],r["full_name"],r["role"],
                "Sim" if r["active"] else "Não",r["created_at"]))

    def add_user(self):
        dialog = UserDialog(self.root)
        self.root.wait_window(dialog)
        if dialog.result:
            try:
                new_id = self.db.create_user(*dialog.result)
                self.db.add_history(None,self.user["id"],"Cadastro de usuário",details=f"Usuário {dialog.result[0]} criado (ID {new_id}).")
                self.db.conn.commit()
                self.refresh_users()
            except sqlite3.IntegrityError:
                messagebox.showerror("Login existente","Já existe um usuário com esse login.")

    def toggle_user(self):
        selection = self.user_tree.selection()
        if not selection:
            messagebox.showinfo("Seleção necessária","Selecione um usuário.")
            return
        values = self.user_tree.item(selection[0],"values")
        user_id = int(values[0])
        if user_id == self.user["id"]:
            messagebox.showwarning("Operação não permitida","Não é possível desativar a própria conta durante a sessão.")
            return
        currently_active = values[4] == "Sim"
        action = "desativar" if currently_active else "ativar"
        if messagebox.askyesno("Confirmar",f"Deseja {action} o usuário {values[2]}?"):
            self.db.set_user_active(user_id,0 if currently_active else 1)
            self.db.add_history(None,self.user["id"],"Alteração de usuário",details=f"Usuário {values[1]}: {action}.")
            self.db.conn.commit()
            self.refresh_users()

    def block_window_close(self):
        messagebox.showinfo("Logout necessário", "Para sair do sistema, utilize o botão FAZER LOGOUT.", parent=self.root)

    def logout(self):
        if messagebox.askyesno("Confirmar logout", "Deseja encerrar sua sessão?"):
            self.db.log_access(self.user["id"], self.user["username"], "Logout realizado")
            self.root.destroy()
            launch()


class UserDialog(tk.Toplevel):
    def __init__(self,parent):
        super().__init__(parent)
        self.result = None
        self.title("Cadastrar usuário")
        self.configure(bg=BG)
        self.resizable(False,False)
        self.transient(parent)
        self.grab_set()
        frame = ttk.Frame(self,padding=18)
        frame.pack(fill="both",expand=True)
        ttk.Label(frame,text="NOVA CONTA DE ACESSO",style="Section.TLabel").grid(row=0,column=0,columnspan=2,sticky="w",pady=(0,12))
        self.name = tk.StringVar()
        self.username = tk.StringVar()
        self.password = tk.StringVar()
        self.confirm = tk.StringVar()
        self.role = tk.StringVar(value="Operador")
        fields = [("Nome completo",self.name),("Login",self.username),("Senha",self.password),("Confirmar senha",self.confirm)]
        for i,(label,var) in enumerate(fields,1):
            ttk.Label(frame,text=label,style="Field.TLabel").grid(row=i,column=0,sticky="w",pady=7)
            ttk.Entry(frame,textvariable=var,show="*" if "Senha" in label else "",width=32).grid(row=i,column=1,pady=7)
        ttk.Label(frame,text="Perfil",style="Field.TLabel").grid(row=5,column=0,sticky="w",pady=7)
        ttk.Combobox(frame,textvariable=self.role,values=ROLES,state="readonly",width=29).grid(row=5,column=1,pady=7)
        buttons=ttk.Frame(frame)
        buttons.grid(row=6,column=0,columnspan=2,sticky="e",pady=(12,0))
        ttk.Button(buttons,text="Cancelar",command=self.destroy).pack(side="right",padx=(8,0))
        ttk.Button(buttons,text="Criar usuário",style="Accent.TButton",command=self.save).pack(side="right")

    def save(self):
        name,username,pwd,confirm = self.name.get().strip(),self.username.get().strip(),self.password.get(),self.confirm.get()
        if not name or not username or not pwd:
            messagebox.showwarning("Campos obrigatórios","Preencha todos os campos.",parent=self); return
        if len(pwd)<8:
            messagebox.showwarning("Senha fraca","A senha deve ter pelo menos 8 caracteres.",parent=self); return
        if pwd != confirm:
            messagebox.showwarning("Senhas diferentes","A confirmação da senha não confere.",parent=self); return
        self.result=(username,name,pwd,self.role.get())
        self.destroy()


class FirstAdminDialog(tk.Toplevel):
    def __init__(self,parent):
        super().__init__(parent)
        self.result=None
        self.title("Configuração inicial")
        self.configure(bg=BG)
        self.resizable(False,False)
        self.transient(parent)
        self.grab_set()
        frame=ttk.Frame(self,padding=22)
        frame.pack(fill="both",expand=True)
        ttk.Label(frame,text="BEM-VINDO AO TICKET CONTROL",style="Title.TLabel").pack(anchor="w")
        ttk.Label(frame,text="Crie a primeira conta administradora para iniciar o sistema.",style="Sub.TLabel").pack(anchor="w",pady=(4,16))
        self.name=tk.StringVar()
        self.username=tk.StringVar()
        self.password=tk.StringVar()
        self.confirm=tk.StringVar()
        for label,var,masked in [("Nome completo",self.name,False),("Login",self.username,False),
                                 ("Senha (mínimo 8 caracteres)",self.password,True),("Confirmar senha",self.confirm,True)]:
            ttk.Label(frame,text=label,style="Field.TLabel").pack(anchor="w",pady=(7,3))
            ttk.Entry(frame,textvariable=var,show="*" if masked else "",width=40).pack(fill="x")
        ttk.Button(frame,text="Criar administrador",style="Accent.TButton",command=self.save).pack(anchor="e",pady=(18,0))

    def save(self):
        name,username,pwd,confirm=self.name.get().strip(),self.username.get().strip(),self.password.get(),self.confirm.get()
        if not name or not username or not pwd:
            messagebox.showwarning("Campos obrigatórios","Preencha todos os campos.",parent=self); return
        if len(pwd)<8:
            messagebox.showwarning("Senha fraca","Utilize pelo menos 8 caracteres.",parent=self); return
        if pwd!=confirm:
            messagebox.showwarning("Senhas diferentes","A confirmação não confere.",parent=self); return
        self.result=(username,name,pwd,"Administrador")
        self.destroy()


class LoginWindow:
    def __init__(self,root,db):
        self.root=root
        self.db=db
        self.user=None
        self.root.title(f"{APP_NAME} | Acesso")
        self.root.geometry("520x560")
        self.root.resizable(False, False)
        self.root.configure(bg=NAVY)
        self.root.protocol("WM_DELETE_WINDOW", self.block_window_close)
        self.build()
        if db.user_count()==0:
            self.root.after(150,self.setup_first_admin)

    def block_window_close(self):
        messagebox.showinfo("Encerramento", "A janela de acesso não pode ser fechada pelo X. Entre no sistema e utilize FAZER LOGOUT.", parent=self.root)

    def build(self):
        panel=tk.Frame(self.root,bg=WHITE,padx=42,pady=34)
        panel.place(relx=.5,rely=.5,anchor="center",width=430,height=455)
        tk.Label(panel,text="▦",font=("Segoe UI",30),bg=WHITE,fg=BLUE).pack()
        tk.Label(panel,text="TICKET CONTROL",font=("Segoe UI",17,"bold"),bg=WHITE,fg=NAVY).pack(pady=(2,2))
        tk.Label(panel,text="GERENCIAMENTO DE SERVIÇOS DE TI",font=("Segoe UI",9,"bold"),bg=WHITE,fg=MUTED).pack(pady=(0,24))
        tk.Label(panel,text="Usuário",anchor="w",bg=WHITE,fg=TEXT,font=("Segoe UI",9,"bold")).pack(fill="x")
        self.username=tk.StringVar()
        user_entry=ttk.Entry(panel,textvariable=self.username)
        user_entry.pack(fill="x",pady=(5,13),ipady=5)
        tk.Label(panel,text="Senha",anchor="w",bg=WHITE,fg=TEXT,font=("Segoe UI",9,"bold")).pack(fill="x")
        self.password=tk.StringVar()
        pass_entry=ttk.Entry(panel,textvariable=self.password,show="*")
        pass_entry.pack(fill="x",pady=(5,18),ipady=5)
        ttk.Button(panel,text="ENTRAR NO SISTEMA",style="Accent.TButton",command=self.login).pack(fill="x")
        tk.Label(panel,text="Acesso restrito a usuários autorizados",bg=WHITE,fg=MUTED,font=("Segoe UI",9)).pack(pady=(20,0))
        user_entry.focus_set()
        pass_entry.bind("<Return>",lambda e:self.login())
        user_entry.bind("<Return>",lambda e:pass_entry.focus_set())

    def setup_first_admin(self):
        dialog=FirstAdminDialog(self.root)
        self.root.wait_window(dialog)
        if dialog.result:
            try:
                self.db.create_user(*dialog.result)
                messagebox.showinfo("Configuração concluída","Administrador criado. Faça login com as credenciais cadastradas.",parent=self.root)
            except sqlite3.IntegrityError:
                messagebox.showerror("Erro","Não foi possível criar o usuário.",parent=self.root)
        else:
            if self.db.user_count()==0:
                messagebox.showwarning("Configuração necessária","É necessário criar um administrador para utilizar o sistema.",parent=self.root)
                self.root.destroy()

    def login(self):
        user=self.db.authenticate(self.username.get(),self.password.get())
        if not user:
            messagebox.showerror("Acesso não autorizado","Usuário ou senha inválidos, ou conta desativada.",parent=self.root)
            self.password.set("")
            return
        self.user=user
        self.root.destroy()


def launch():
    db=Database()
    root=tk.Tk()
    login=LoginWindow(root,db)
    root.mainloop()
    if login.user:
        app_root=tk.Tk()
        TicketControlApp(app_root,db,login.user)
        app_root.mainloop()
        try:
            db.close()
        except Exception:
            pass
    else:
        try:
            db.close()
        except Exception:
            pass


if __name__ == "__main__":
    launch()
