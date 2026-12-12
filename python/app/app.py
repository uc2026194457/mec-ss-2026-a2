#!/usr/bin/env python
# -*- coding: utf-8 -*-
import hashlib

from flask import Flask, render_template, g, request, redirect, url_for,  make_response, session, abort
import logging, psycopg2, secrets, os, datetime
import pyotp
import io, re
import qrcode
import qrcode.image.svg

from decimal import Decimal, InvalidOperation

app = Flask(__name__)
app.secret_key = os.environ["FLASK_SECRET_KEY"]



@app.route("/")
def home():
    return render_template("index.html")



@app.route("/part1.html", methods=['GET'])
def login():
    return render_template("part1.html")


def hashing(password: str, salt: str) -> str:
    hash = hashlib.pbkdf2_hmac("sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),600_000).hex()
    return hash

@app.route("/part1_vulnerable", methods=['GET', 'POST'])
def part1_vulnerable():
    logger.info("---- part1_vulnerable ----")

    conn = get_db()
    cur = conn.cursor()

    if request.method == 'GET':
        password = request.args.get('v_password', '') # '' adicionadas para evitar devolver None e por conseguinte não deixava correr o código
        username = request.args.get('v_username', '')
        remember = request.args.get('v_remember', '')
    else:
        password = request.form.get('v_password', '')
        username = request.form.get('v_username', '')
        remember = request.form.get('v_remember', '')


    logger.info("v_password  -> " + password)
    logger.info("v_username  -> " + username)
    logger.info("v_remember  -> " + remember)



    cur.execute("SELECT username, password, salt FROM users WHERE username='" + username+ "'")
    credentials = cur.fetchone()


    cur.close()
    conn.close()


    if credentials is None:
        return render_template("part1.html", error1=True)
    else:
        password_hashed = hashing(password, credentials[2])
        if password_hashed == credentials[1]:
            session["username"] = credentials[0]
            return app.redirect("/part2.html")
        else:
            return render_template("part1.html", error2=True)


@app.route("/part1_correct", methods=['GET', 'POST'])
def part1_correct():
    logger.info("---- part1_correct ----")

    if request.method == 'GET':
        return render_template("part1.html")
    else:
        password = request.form.get('c_password', '')
        username = request.form.get('c_username', '')
        remember = request.form.get('c_remember', '')

        conn = get_db()
        cur = conn.cursor()

        cur.execute("SELECT username, password, salt, totp_secret FROM users WHERE username = %s",(username,),) # o psycopg2 trata dos caracteres especiais e a vírgula em (username,) cria um tuplo com 1 elemento
        credentials = cur.fetchone()

        cur.close()
        conn.close()

        if credentials is None:
            return render_template("part1.html", error=True)
        else:
            password_hashed = hashing(password, credentials[2])
            if password_hashed == credentials[1]:
                totp_secret = credentials[3]
                if totp_secret:
                    # password correta -> exige o 2.º fator (TOTP) antes de autenticar
                    session["pending_2fa"] = credentials[0]
                    session.pop("username", None)
                    return app.redirect("/part1_2fa")
                session["username"] = credentials[0]
                return app.redirect("/part2.html")
            else:
                return render_template("part1.html", error=True)


@app.route("/part1_2fa", methods=['GET', 'POST'])
def part1_2fa():
    logger.info("---- part1_2fa ----")
    username = session.get("pending_2fa")
    if not username:
        return redirect("/part1.html")

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    if request.method == 'GET':
        return render_template("part1_2fa.html")

    # POST: validar token CSRF e o código TOTP (time-based one-time password)
    submitted_token = request.form.get("csrf_token", "")
    if not secrets.compare_digest(submitted_token, session.get("csrf_token", "")):
        abort(403)

    code = request.form.get("c_totp", "").strip()

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT totp_secret FROM users WHERE username = %s", (username,))
    row = cur.fetchone()
    cur.close()
    conn.close()

    secret = row[0] if row else None
    if secret and pyotp.TOTP(secret).verify(code, valid_window=1):
        session.pop("pending_2fa", None)
        session["username"] = username
        return app.redirect("/part2.html")

    return render_template("part1_2fa.html", error=True)


# ---------- Registo de utilizadores (com 2FA/TOTP) ----------
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def make_totp_qr_svg(uri: str, px: int = 220) -> str:
    """Gera o QR code (SVG, sem dependência de Pillow) do otpauth:// URI."""
    qr = qrcode.QRCode(box_size=10, border=4,
                       error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    svg = buf.getvalue().decode("utf-8")
    if svg.startswith("<?xml"):
        svg = svg.split("?>", 1)[1].lstrip()
    svg = re.sub(r'width="[^"]*" height="[^"]*"',
                 f'width="{px}" height="{px}"', svg, count=1)
    return svg


@app.route("/register", methods=['GET', 'POST'])
def register():
    logger.info("---- register ----")
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    if request.method == 'GET':
        return render_template("register.html")

    # POST: proteção CSRF
    submitted_token = request.form.get("csrf_token", "")
    if not secrets.compare_digest(submitted_token, session.get("csrf_token", "")):
        abort(403)

    username = request.form.get("r_username", "").strip()
    password = request.form.get("r_password", "")

    # Validação de entrada (whitelist de caracteres e limites)
    if not USERNAME_RE.match(username):
        return render_template("register.html",
                               error="Username inválido (3–32 caracteres: letras, dígitos, . _ -).")
    if not (8 <= len(password) <= 128):
        return render_template("register.html",
                               error="A password tem de ter entre 8 e 128 caracteres.")

    # Gerar credenciais: salt aleatório, hash PBKDF2 e segredo TOTP
    salt = secrets.token_hex(16)
    password_hashed = hashing(password, salt)
    totp_secret = pyotp.random_base32()

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO users (username, password, salt, totp_secret) VALUES (%s, %s, %s, %s)",
            (username, password_hashed, salt, totp_secret),
        )
        conn.commit()
    except psycopg2.IntegrityError:
        conn.rollback()
        cur.close()
        conn.close()
        return render_template("register.html", error="Esse username já existe.")
    except psycopg2.Error:
        conn.rollback()
        cur.close()
        conn.close()
        logger.exception("register: erro na base de dados")
        return render_template("register.html", error="Ocorreu um erro no registo.")
    cur.close()
    conn.close()

    # QR code (otpauth://) para enrolamento na app autenticadora
    uri = pyotp.TOTP(totp_secret).provisioning_uri(name=username, issuer_name="2FA")
    qr_svg = make_totp_qr_svg(uri)
    return render_template("register.html", registered=True, reg_username=username,
                           totp_secret=totp_secret, qr_svg=qr_svg)


@app.route("/part2.html", methods=['GET'])
def part2():
    if "username" not in session:
        return redirect("/part1.html")

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT author, message FROM messages ORDER BY message_id")
    messages = cur.fetchall()
    cur.close()
    conn.close()
    return render_template("part2.html", messages=messages)


@app.route("/part2_vulnerable", methods=['GET', 'POST'])
def part2_vulnerable():
    logger.info("---- part2_vulnerable ----")
    if "username" not in session:
        return redirect("/part1.html")
    conn = get_db()
    cur = conn.cursor()
    author = session["username"]

    if request.method == 'GET':
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)

        cur.execute("SELECT author, message FROM messages ORDER BY message_id")
        messages = cur.fetchall()
        cur.close()
        conn.close()
        return render_template("part2.html", messages=messages, vulnerable_view=True)
    else:
        text = request.form.get('v_text', '')
        query = ("INSERT INTO messages (author, message) VALUES ('"+ author + "', '" + text + "')")
        logger.info("v_text  -> " + text)
        logger.info("v_author  -> " + author)
        logger.info("v_query  -> " + query)
        cur.execute(query)
        conn.commit()
        cur.close()
        conn.close()
        return redirect("/part2_vulnerable")


@app.route("/part2_correct", methods=['GET', 'POST'])
def part2_correct():
    logger.info("---- part2_correct ----")
    if "username" not in session:
        return redirect("/part1.html")

    author = session["username"]
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT author, message FROM messages ORDER BY message_id")
    messages = cur.fetchall()
    cur.close()
    conn.close()

    if request.method == 'GET':
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return render_template("part2.html", messages=messages, vulnerable_view=False)
    else:
        submitted_token = request.form.get("csrf_token", "")
        expected_token = session.get("csrf_token", "")

        if not expected_token or not secrets.compare_digest(submitted_token, expected_token):
            abort(403)

        text = request.form.get('c_text', '')

        if not text.strip() or len(text) > 256:
            error = ""
            if not text.strip():
                error = "Texto vazio"
            elif len(text) > 256:
                error = "Não exceder os 256 caracteres."

            return render_template("part2.html", messages=messages, error=error, vulnerable_view=False,)

        conn = get_db()
        cur = conn.cursor()

        cur.execute(
            "INSERT INTO messages (author, message) VALUES (%s, %s)",
            (author, text),
        )
        logger.info("c_text  -> " + text)
        logger.info("c_author  -> " + author)
        conn.commit()
        cur.close()
        conn.close()
        return redirect("/part2_correct")






@app.route("/part3.html", methods=['GET'])
def part3():
    if "username" not in session:
        return redirect("/part1.html")
    return render_template("part3.html")


@app.route("/part3_vulnerable", methods=['GET', 'POST'])
def part3_vulnerable():
    logger.info("---- part3_vulnerable ----")
    if "username" not in session:
        return redirect("/part1.html")


    title = request.args.get('v_name', '')
    author = request.args.get('v_author', '')
    category_id = request.args.get('v_category_id', '')
    price_min = request.args.get('v_pricemin', '')
    price_max = request.args.get('v_pricemax', '')
    search_input = request.args.get('v_search_input', '')
    search_field = request.args.get('v_search_field', 'any')
    radio_match = request.args.get('v_radio_match', 'any')
    sp_d = request.args.get('v_sp_d', 'custom')
    date_range = request.args.get('v_sp_date_range', '-1')
    start_month = request.args.get('v_sp_start_month', '0')
    start_day = request.args.get('v_sp_start_day', '0')
    start_year = request.args.get('v_sp_start_year', '')
    end_month = request.args.get('v_sp_end_month', '0')
    end_day = request.args.get('v_sp_end_day', '0')
    end_year = request.args.get('v_sp_end_year', '')
    limit = request.args.get('v_sp_c', '10')
    summaries = request.args.get('v_sp_m', '1')
    sort = request.args.get('v_sp_s', '0')

    # o <select> envia ids, a BD guarda o nome da categoria
    categories = {'1': 'Programming', '2': 'Databases', '3': 'HTML & Web design'}
    # valores do "Within" -> colunas da tabela
    columns = {'title': 'title', 'authors': 'authors', 'desc': 'description',
               'keys': 'keywords', 'notes': 'notes'}

    # todos os valores são concatenados diretamente na query
    query = ("SELECT title, authors, category, price, book_date, description "
             "FROM books WHERE 1=1 ")

    if title:
        query += "AND title ILIKE '%" + title + "%' "
    if author:
        query += "AND authors ILIKE '%" + author + "%' "
    if category_id:
        query += "AND category = '" + categories.get(category_id, category_id) + "' "
    if price_min:
        query += "AND price >= " + price_min + " "  # sem aspas -> SQLi numérica
    if price_max:
        query += "AND price <= " + price_max + " "

    # Advanced: Search For + Within + Match
    if search_input.strip():
        if search_field in columns:
            fields = [columns[search_field]]
        else:  # 'any' = em todas as colunas
            fields = list(columns.values())

        if radio_match == 'phrase':
            terms = [search_input]  # frase exata
        else:
            terms = search_input.split()  # palavra a palavra

        term_conditions = []
        for term in terms:
            per_field = " OR ".join(f + " ILIKE '%" + term + "%'" for f in fields)
            term_conditions.append("(" + per_field + ")")

        joiner = " AND " if radio_match == 'all' else " OR "
        query += "AND (" + joiner.join(term_conditions) + ") "

    # Date
    if sp_d == 'specific':
        if start_year and start_month != '0' and start_day != '0':
            query += ("AND book_date >= '" + start_year + "-" + start_month +
                      "-" + start_day + "' ")
        if end_year and end_month != '0' and end_day != '0':
            query += ("AND book_date <= '" + end_year + "-" + end_month +
                      "-" + end_day + "' ")
    elif date_range != '-1':
        query += "AND book_date >= CURRENT_DATE - " + date_range + " "

    # Sort by + Show
    if sort == '1':
        query += "ORDER BY book_date DESC "
    else:  # relevance
        query += "ORDER BY recomendation DESC, title "
    query += "LIMIT " + limit

    logger.info("v_query -> " + query)

    conn = get_db()
    cur = conn.cursor()
    error = None
    books = []
    try:
        cur.execute(query)
        books = cur.fetchall()
    except psycopg2.Error as e:
        error = str(e)  # devolve o erro da BD ao utilizador
    finally:
        cur.close()
        conn.close()

    return render_template("part3.html",
                           books=books,
                           show_summary=(summaries == '1'),
                           search_term=search_input,
                           error=error,
                           vulnerable_view=True)










# ---------- Part 3: whitelists ----------
P3_CATEGORIES   = {'1': 'Programming', '2': 'Databases', '3': 'HTML & Web design'}
P3_SEARCH_FIELDS = {
    'any':     ['title', 'authors', 'description', 'keywords', 'notes'],
    'title':   ['title'],
    'authors': ['authors'],
    'desc':    ['description'],
    'keys':    ['keywords'],
    'notes':   ['notes'],
}
P3_MATCH       = {'any', 'all', 'phrase'}
P3_DATE_MODES  = {'custom', 'specific'}
P3_DATE_RANGES = {'-1', '7', '14', '30', '60', '90', '180', '365', '730'}
P3_LIMITS      = {'5', '10', '25', '50', '100'}
P3_SORTS       = {'0': "ORDER BY recomendation DESC, title",
                  '1': "ORDER BY book_date DESC, title"}
P3_MAX_TERMS   = 10


def like_escape(value: str) -> str:
    """Faz com que %, _ e \\ escritos pelo utilizador sejam literais no ILIKE."""
    return (value.replace('\\', '\\\\')
                 .replace('%', '\\%')
                 .replace('_', '\\_'))


def parse_price(value: str):
    """'' -> None; número válido entre 0 e 999999.99 -> Decimal; resto -> ValueError."""
    if value == '':
        return None
    try:
        price = Decimal(value)
    except InvalidOperation:
        raise ValueError("preço inválido")
    if not price.is_finite() or price < 0 or price > Decimal('999999.99'):
        raise ValueError("preço fora dos limites")
    return price


def parse_date(year: str, month: str, day: str):
    """Tudo vazio -> None; data válida -> date; incompleta/inválida -> ValueError."""
    if year == '' and month == '0' and day == '0':
        return None
    if len(year) != 4 or not year.isdigit():
        raise ValueError("ano inválido")
    return datetime.date(int(year), int(month), int(day))   # ValueError se inválida



@app.route("/part3_correct", methods=['GET'])
def part3_correct():
    logger.info("---- part3_correct ----")
    if "username" not in session:
        return redirect("/part1.html")

    args = request.args
    title        = args.get('c_name', '').strip()
    author       = args.get('c_author', '').strip()
    category_id  = args.get('c_category_id', '')
    price_min_s  = args.get('c_pricemin', '').strip()
    price_max_s  = args.get('c_pricemax', '').strip()
    search_input = args.get('c_search_input', '').strip()
    search_field = args.get('c_search_field', 'any')
    radio_match  = args.get('c_radio_match', 'any')
    sp_d         = args.get('c_sp_d', 'custom')
    date_range   = args.get('c_sp_date_range', '-1')
    limit        = args.get('c_sp_c', '10')
    summaries    = args.get('c_sp_m', '1')
    sort         = args.get('c_sp_s', '0')

    # ---------- 1. Validação (whitelists, tamanhos, tipos) ----------
    errors = []

    if len(title) > 200 or len(author) > 100 or len(search_input) > 200:
        errors.append("Campos de texto demasiado longos.")
    if category_id and category_id not in P3_CATEGORIES:
        errors.append("Categoria inválida.")
    if search_field not in P3_SEARCH_FIELDS:
        errors.append("Campo de pesquisa inválido.")
    if radio_match not in P3_MATCH:
        errors.append("Tipo de correspondência inválido.")
    if sp_d not in P3_DATE_MODES or date_range not in P3_DATE_RANGES:
        errors.append("Opção de data inválida.")
    if limit not in P3_LIMITS or summaries not in ('0', '1') or sort not in P3_SORTS:
        errors.append("Opções de apresentação inválidas.")

    price_min = price_max = None
    try:
        price_min = parse_price(price_min_s)
        price_max = parse_price(price_max_s)
        if price_min is not None and price_max is not None and price_min > price_max:
            errors.append("O preço mínimo não pode ser maior que o máximo.")
    except ValueError:
        errors.append("Os preços têm de ser números entre 0 e 999999.99.")

    start_date = end_date = None
    if sp_d == 'specific':
        try:
            start_date = parse_date(args.get('c_sp_start_year', '').strip(),
                                    args.get('c_sp_start_month', '0'),
                                    args.get('c_sp_start_day', '0'))
            end_date = parse_date(args.get('c_sp_end_year', '').strip(),
                                  args.get('c_sp_end_month', '0'),
                                  args.get('c_sp_end_day', '0'))
            if start_date and end_date and start_date > end_date:
                errors.append("A data inicial não pode ser posterior à final.")
        except ValueError:
            errors.append("Data inválida (preencha dia, mês e ano).")

    if errors:
        return render_template("part3.html", books=[], error=" ".join(errors),
                               search_term=search_input, show_summary=False,
                               vulnerable_view=False)

    # ---------- 2. Construção da query: só placeholders %s ----------
    conditions = []
    params = []

    if title:
        conditions.append("title ILIKE %s ESCAPE '\\'")
        params.append('%' + like_escape(title) + '%')
    if author:
        conditions.append("authors ILIKE %s ESCAPE '\\'")
        params.append('%' + like_escape(author) + '%')
    if category_id:
        conditions.append("category = %s")
        params.append(P3_CATEGORIES[category_id])          # valor vem da whitelist
    if price_min is not None:
        conditions.append("price >= %s")
        params.append(price_min)
    if price_max is not None:
        conditions.append("price <= %s")
        params.append(price_max)

    if search_input:
        fields = P3_SEARCH_FIELDS[search_field]              # nomes de colunas: só da whitelist
        terms = [search_input] if radio_match == 'phrase' else search_input.split()
        terms = terms[:P3_MAX_TERMS]                         # evita queries gigantes (DoS)

        term_conditions = []
        for term in terms:
            per_field = " OR ".join(f"{col} ILIKE %s ESCAPE '\\'" for col in fields)
            term_conditions.append("(" + per_field + ")")
            params.extend(['%' + like_escape(term) + '%'] * len(fields))

        joiner = " AND " if radio_match == 'all' else " OR "
        conditions.append("(" + joiner.join(term_conditions) + ")")

    if sp_d == 'specific':
        if start_date:
            conditions.append("book_date >= %s")
            params.append(start_date)
        if end_date:
            conditions.append("book_date <= %s")
            params.append(end_date)
    elif date_range != '-1':
        conditions.append("book_date >= CURRENT_DATE - %s")
        params.append(int(date_range))

    query = ("SELECT title, authors, category, price, book_date, description "
             "FROM books")
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " " + P3_SORTS[sort] + " LIMIT %s"             # ORDER BY vem da whitelist
    params.append(int(limit))

    logger.info("c_query -> %s", query)                     # só a query com placeholders

    # ---------- 3. Execução com tratamento de erros genérico ----------
    books = []
    error = None
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(query, params)
        books = cur.fetchall()
    except psycopg2.Error:
        logger.exception("part3_correct: erro na base de dados")   # detalhe só no log
        error = "Ocorreu um erro ao realizar a pesquisa."          # mensagem genérica
    finally:
        cur.close()
        conn.close()

    return render_template("part3.html",
                           books=books,
                           show_summary=(summaries == '1'),
                           search_term=search_input,
                           error=error,
                           vulnerable_view=False)


@app.route("/demo", methods=['GET', 'POST'])
def demo():
    logger.info("\n DEMO \n")

    conn = get_db()
    cur = conn.cursor()

    logger.info("---- users  ----")
    cur.execute("SELECT * FROM users")
    rows = cur.fetchall()

    for row in rows:
        logger.info(row)

    for row in rows:
        logger.info(row)

    logger.info("---- messages ----")
    cur.execute("SELECT * FROM messages")
    rows = cur.fetchall()

    for row in rows:
        logger.info(row)

    logger.info("---- books ----")
    cur.execute("SELECT * FROM books")
    rows = cur.fetchall()

    for row in rows:
        logger.info(row)

    conn.close ()
    logger.info("\n---------------------\n\n")

    return "/demo"


##########################################################
## DATABASE ACCESS
##########################################################

def get_db():
    db = psycopg2.connect(user = "ddss-database-assignment-2",
                password = "ddss-database-assignment-2",
                host = "db",
                port = "5432",
                database = "ddss-database-assignment-2")
    return db





##########################################################
## MAIN
##########################################################
if __name__ == "__main__":
    logging.basicConfig(filename="log_file.log")

    logger = logging.getLogger('logger')
    logger.setLevel(logging.DEBUG)
    ch = logging.StreamHandler()
    ch.setLevel(logging.DEBUG)

    # create formatter
    formatter = logging.Formatter('%(asctime)s [%(levelname)s] %(name)s:  %(message)s')

    # add formatter to ch
    ch.setFormatter(formatter)

    # add ch to logger
    logger.addHandler(ch)

    logger.info("\n---------------------\n\n")

    app.run(host="0.0.0.0", debug=True, threaded=True)
