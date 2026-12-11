#!/usr/bin/env python
# -*- coding: utf-8 -*-
import hashlib

from flask import Flask, render_template, g, request, redirect, url_for,  make_response, session, abort
import logging, psycopg2, secrets, os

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

        cur.execute("SELECT username, password, salt FROM users WHERE username = %s",(username,),) # o psycopg2 trata dos caracteres especiais e a vírgula em (username,) cria um tuplo com 1 elemento
        credentials = cur.fetchone()

        cur.close()
        conn.close()

        if credentials is None:
            return render_template("part1.html", error=True)
        else:
            password_hashed = hashing(password, credentials[2])
            if password_hashed == credentials[1]:
                session["username"] = credentials[0]
                return app.redirect("/part2.html")
            else:
                return render_template("part1.html", error=True)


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







@app.route("/part3_correct", methods=['GET'])
def part3_correct():
    logger.info("---- part3_correct ----")
    if "username" not in session or request.method !='GET':
        return redirect("/part1.html")


    #TODO

    conn = get_db()
    cur = conn.cursor()

    cur.close()
    conn.close()

    return "/part3_correct"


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





