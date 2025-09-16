from flask import Flask, render_template, request, jsonify, redirect, url_for, session, send_file
import csv
import io
import secrets

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

SUSPICIOUS_KEYWORDS = [
    'free', 'bank', 'verification', 'get-rich', 'login', 'prize', 'account', 'update', 'secure', 'offer', 'bonus', 'bitcoin', 'cheap', 'win'
]

def load_url_dataset():
    urls = []
    try:
        with open('urls.csv', newline='') as csvfile:
            reader = csv.DictReader(csvfile)
            for row in reader:
                urls.append(row)
    except Exception:
        pass
    return urls

def analyze_url(input_url):
    dataset = load_url_dataset()
    for entry in dataset:
        if input_url.strip().lower() == entry['url'].strip().lower():
            return {
                "label": entry['label'],
                "reason": "Matched in database",
                "keywords": [],
                "highlighted": input_url
            }
    found_keywords = [k for k in SUSPICIOUS_KEYWORDS if k in input_url.lower()]
    highlighted_url = input_url
    for keyword in found_keywords:
        highlighted_url = highlighted_url.replace(keyword, f"<mark>{keyword}</mark>")
    if found_keywords:
        return {
            "label": "phishing",
            "reason": "Suspicious keywords found",
            "keywords": found_keywords,
            "highlighted": highlighted_url
        }
    return {
        "label": "benign",
        "reason": "No suspicious features detected",
        "keywords": [],
        "highlighted": input_url
    }

def analyze_bulk(urls):
    results = []
    for url in urls:
        result = analyze_url(url)
        result['url'] = url
        results.append(result)
    return results

def get_stats(history):
    total = len(history)
    phishing = sum(1 for h in history if h['label'] == 'phishing')
    benign = sum(1 for h in history if h['label'] == 'benign')
    keyword_counts = {}
    for h in history:
        for k in h.get('keywords', []):
            keyword_counts[k] = keyword_counts.get(k, 0) + 1
    top_keywords = sorted(keyword_counts.items(), key=lambda x: -x[1])
    return {
        'total': total,
        'phishing': phishing,
        'benign': benign,
        'top_keywords': top_keywords[:5]
    }

@app.route("/", methods=["GET", "POST"])
def index():
    if 'username' not in session:
        return redirect(url_for('login'))
    history = session.get('history', [])
    stats = get_stats(history)
    feedback = session.get('feedback', [])
    result = None
    bulk_results = None
    msg = None
    if request.method == "POST":
        if 'url' in request.form:
            url = request.form.get("url")
            result = analyze_url(url)
            result['url'] = url
            history.append(result)
            session['history'] = history
        elif 'bulkfile' in request.files:
            file = request.files['bulkfile']
            if file.filename.endswith('.csv'):
                file_content = file.stream.read().decode('utf-8')
                reader = csv.reader(io.StringIO(file_content))
                urls = [row[0] for row in reader if row]
                bulk_results = analyze_bulk(urls)
                session['history'] = history + bulk_results
                msg = f"Analyzed {len(bulk_results)} URLs from uploaded file."
            else:
                msg = "Please upload a CSV file with URLs."
    return render_template("index.html", result=result, history=history, stats=stats, bulk_results=bulk_results, msg=msg, feedback=feedback, username=session['username'])

@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    data = request.get_json()
    url = data.get("url")
    analysis = analyze_url(url)
    return jsonify({"url": url, "label": analysis["label"], "reason": analysis["reason"], "keywords": analysis["keywords"]})

@app.route("/feedback", methods=["POST"])
def feedback():
    url = request.form.get('url')
    label = request.form.get('label')
    feedback_type = request.form.get('feedback')
    entry = {"url": url, "label": label, "feedback": feedback_type}
    feedback_list = session.get('feedback', [])
    feedback_list.append(entry)
    session['feedback'] = feedback_list
    return redirect(url_for('index'))

@app.route("/export")
def export():
    history = session.get('history', [])
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['url', 'classification', 'reason', 'keywords'])
    for h in history:
        writer.writerow([h['url'], h['label'], h['reason'], ','.join(h['keywords'])])
    output.seek(0)
    return send_file(io.BytesIO(output.getvalue().encode()), mimetype="text/csv", as_attachment=True, download_name="analysis_results.csv")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        session['username'] = username
        session['history'] = []
        session['feedback'] = []
        return redirect(url_for('index'))
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for('login'))

if __name__ == "__main__":
    app.run(debug=True)