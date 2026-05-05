from flask import Flask, request, jsonify, render_template
import mysql.connector
from mysql.connector import Error

app = Flask(__name__)

# --- DATABASE CONNECTION ---
def get_db_connection():
    try:
        conn = mysql.connector.connect(
            host='localhost',
            database='soc_db',
            user='root',                   
            password='admin123'  # <-- UPDATE THIS
        )
        return conn
    except Error as e:
        print(f"Error connecting to MySQL: {e}")
        return None

# --- ROUTE 0: SERVE THE DASHBOARD UI ---
@app.route('/')
def home():
    return render_template('index.html')

# --- ROUTE 1: VIEW ALL INCIDENTS (UPGRADED WITH SQL JOIN) ---
@app.route('/incidents', methods=['GET'])
def get_incidents():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    
    # We use a JOIN here to get the actual Threat Name and Severity from the other table!
    query = """
        SELECT i.*, t.threat_name, t.severity_level 
        FROM Incidents i
        JOIN Threat_Types t ON i.threat_type_id = t.threat_type_id
        ORDER BY i.reported_at DESC
    """
    cursor.execute(query)
    incidents = cursor.fetchall()
    
    cursor.close()
    conn.close()
    return jsonify(incidents), 200

# --- ROUTE 2: RESOLVE AN INCIDENT ---
@app.route('/incidents/<int:incident_id>/resolve', methods=['POST'])
def resolve_incident(incident_id):
    data = request.json
    action_taken = data.get('action_taken')
    
    if not action_taken:
        return jsonify({"error": "action_taken is required"}), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.callproc('Resolve_Incident', [incident_id, action_taken])
        conn.commit()
        return jsonify({"message": f"Incident {incident_id} successfully mitigated."}), 200
    except Error as e:
        conn.rollback()
        return jsonify({"error": f"Transaction failed: {str(e)}"}), 500
    finally:
        cursor.close()
        conn.close()

# --- ROUTE 3: LOG A NEW THREAT ---
@app.route('/incidents', methods=['POST'])
def log_incident():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    data = request.json
    
    try:
        query = "INSERT INTO Incidents (threat_type_id, description, source_ip) VALUES (%s, %s, %s)"
        cursor.execute(query, (data['threat_type_id'], data['description'], data.get('source_ip')))
        conn.commit()
        return jsonify({"message": "Incident logged successfully!", "incident_id": cursor.lastrowid}), 201
    except Error as e:
        return jsonify({"error": str(e)}), 400
    finally:
        cursor.close()
        conn.close()

if __name__ == '__main__':
    print("Starting SOC Backend Server...")
    app.run(debug=True, port=5000)