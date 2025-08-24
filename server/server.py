from flask import Flask, request, render_template, jsonify
import configparser

config = configparser.ConfigParser()
config.read('/app/config.ini')
web_port = config.getint('server', 'web_port')

app = Flask(__name__)

RANSOM_PRICE = 0.1 # in BTC
DB_PATH = '/app/data/database.txt'

def loaddb():
    database = []
    try:
        with open(DB_PATH, "r") as f:
            database = [line.strip() for line in f if line.strip()]
        return database
    except OSError:
        return []

def get_key(id):
    database = loaddb()
    if 0 <= id < len(database):
        return database[id]
    return None

def verify_transaction(transaction_id):
    return True

@app.route('/')
def index():
    return render_template('index.html', ransom_price=RANSOM_PRICE)

@app.route('/get_key', methods=['POST'])
def fetch_key():
    id_str = request.form.get('id')
    transaction_id = request.form.get('transaction')
    if id_str is None or transaction_id is None:
        return jsonify({'error': 'Missing fields'}), 400
    try:
        id = int(id_str)
    except ValueError:
        return jsonify({'error': 'Invalid ID'}), 400

    key = get_key(id)
    if not key:
        return jsonify({'error': 'Key not found'}), 404
    if verify_transaction(transaction_id):
        return jsonify({'key': key})
    return jsonify({'error': 'Transaction not verified'}), 404

if __name__ == "__main__":
    app.run(host='0.0.0.0', port=web_port)
