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
    
   

    return "/part3_vulnerable"


@app.route("/part3_correct", methods=['GET', 'POST'])
def part3_correct():
    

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





