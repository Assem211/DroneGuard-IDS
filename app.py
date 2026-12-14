import time
import uuid
import json
import sqlite3
from pathlib import Path

import streamlit as st
import pandas as pd
import numpy as np
import joblib
import plotly.express as px

from database import (
    init_database,
    save_incident,
    clear_incidents
)

from risk_engine import calculate_risk

st.set_page_config(
    page_title="DroneGuard IDS",
    page_icon="🛡️",
    layout="wide"
)

init_database()

st.markdown("""
<style>
.block-container {
    padding-top: 2rem;
}
[data-testid="stMetric"] {
    background: #162033;
    border: 1px solid #26364d;
    padding: 15px;
    border-radius: 12px;
}
[data-testid="stMetricValue"] {
    color: #38bdf8;
}
</style>
""", unsafe_allow_html=True)

@st.cache_resource
def load_model():
    return joblib.load("models/drone_ids.pkl")

bundle = load_model()

model = bundle["model"]
features = bundle["features"]
normal_label = bundle["normal_label"]

st.sidebar.title("🛡️ DroneGuard")
st.sidebar.caption("UAV Cybersecurity Platform")

page = st.sidebar.radio(
    "Navigation",
    [
        "Overview",
        "Security Monitoring",
        "Incident History",
        "Model Evaluation",
        "Explainable AI"
    ]
)

st.sidebar.divider()
st.sidebar.success("IDS Engine Online")
st.sidebar.write("Model: Random Forest")
st.sidebar.write("Mode: Offline Traffic Analysis")

def classify_traffic(df, run_id, offset=0):

    df.columns = df.columns.str.strip()

    missing = [
        col for col in features
        if col not in df.columns
    ]

    if missing:
        raise ValueError(
            "Missing required features: " + ", ".join(missing)
        )

    X = df[features].apply(
        pd.to_numeric, errors="coerce"
    )

    X = X.replace(
        [np.inf, -np.inf], np.nan
    )

    if X.isna().all(axis=1).any():
        raise ValueError(
            "One or more rows contain no valid features."
        )

    predictions = model.predict(X)
    confidence = model.predict_proba(X).max(axis=1)

    records = []

    for i, (pred, conf) in enumerate(
        zip(predictions, confidence)
    ):

        pred = str(pred)
        score, severity = calculate_risk(
            pred, conf, normal_label
        )

        status = (
            "NORMAL" if pred == normal_label
            else "THREAT"
        )

        event_id = f"{run_id}-{offset+i}"

        records.append({
            "Event ID": event_id,
            "Prediction": pred,
            "Confidence": round(float(conf) * 100, 2),
            "Risk Score": score,
            "Severity": severity,
            "Status": status
        })

        if status == "THREAT":
            save_incident(
                event_id, pred,
                float(conf), score, severity
            )

    return pd.DataFrame(records)


def display_results(results):

    normal = int(
        (results["Status"] == "NORMAL").sum()
    )

    threats = int(
        (results["Status"] == "THREAT").sum()
    )

    critical = int(
        (results["Severity"] == "CRITICAL").sum()
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Packets Analyzed", len(results))
    c2.metric("Normal Records", normal)
    c3.metric("Detected Threats", threats)
    c4.metric("Critical Events", critical)

    if threats > 0:
        st.error(
            f"SECURITY ALERT: {threats} suspicious "
            "records detected."
        )
    else:
        st.success(
            "No suspicious activity detected."
        )

    left, right = st.columns(2)

    with left:
        fig = px.pie(
            results,
            names="Status",
            title="Network Security Status",
            hole=0.5,
            color="Status",
            color_discrete_map={
                "NORMAL": "#22c55e",
                "THREAT": "#ef4444"
            }
        )
        st.plotly_chart(fig, use_container_width=True)

    with right:
        counts = (
            results["Prediction"]
            .value_counts()
            .rename_axis("Traffic Type")
            .reset_index(name="Records")
        )

        fig = px.bar(
            counts,
            x="Traffic Type",
            y="Records",
            color="Traffic Type",
            title="Traffic Classification"
        )

        st.plotly_chart(fig, use_container_width=True)

    st.subheader("Analyzed Security Events")

    st.dataframe(
        results,
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        "Download Security Report",
        results.to_csv(index=False),
        "droneguard_security_report.csv",
        "text/csv"
    )


if page == "Overview":

    st.title("🛡️ DroneGuard Security Operations Center")

    st.caption(
        "Intelligent UAV Intrusion Detection "
        "and Security Monitoring"
    )

    metadata = json.loads(
        Path("reports/metadata.json").read_text()
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "Training Records",
        metadata["Training Records"]
    )

    c2.metric(
        "Testing Records",
        metadata["Testing Records"]
    )

    c3.metric(
        "Security Features",
        metadata["Features"]
    )

    c4.metric(
        "Traffic Classes",
        len(metadata["Classes"])
    )

    st.success(
        "System operational - ML model loaded successfully."
    )

    st.subheader("System Architecture")

    st.graphviz_chart("""
        digraph {
            rankdir=LR;
            node [shape=box, style=rounded];
            Dataset -> Preprocessing;
            Preprocessing -> IDS;
            IDS -> RiskEngine;
            RiskEngine -> Dashboard;
            RiskEngine -> Database;
            Database -> Dashboard;
        }
    """)

    st.subheader("Supported Traffic Classes")
    st.dataframe(
        pd.DataFrame({
            "Traffic Class": bundle["classes"]
        }),
        hide_index=True
    )

    st.info(
        "DroneGuard analyzes recorded UAV network traffic. "
        "No physical drone or live attack is required."
    )


elif page == "Security Monitoring":

    st.title("📡 Security Monitoring")

    source = st.selectbox(
        "Select Traffic Source",
        [
            "Normal Traffic",
            "Attack Traffic",
            "Mixed Traffic",
            "Upload CSV"
        ]
    )

    file_map = {
        "Normal Traffic": "data/normal_traffic.csv",
        "Attack Traffic": "data/attack_traffic.csv",
        "Mixed Traffic": "data/test_traffic.csv"
    }

    if source == "Upload CSV":

        uploaded = st.file_uploader(
            "Upload recorded network traffic",
            type=["csv"]
        )

        df = (
            pd.read_csv(uploaded)
            if uploaded is not None
            else None
        )

    else:
        df = pd.read_csv(file_map[source])

    mode = st.radio(
        "Monitoring Mode",
        ["Batch Analysis", "Traffic Replay"],
        horizontal=True
    )

    max_records = st.slider(
        "Maximum Records",
        100, 5000, 1000, 100
    )

    if mode == "Traffic Replay":

        batch_size = st.slider(
            "Replay Batch Size",
            10, 200, 100, 10
        )

        delay = st.slider(
            "Replay Delay (seconds)",
            0.1, 1.0, 0.3, 0.1
        )

    if st.button(
        "Start Security Monitoring",
        type="primary"
    ):

        st.session_state.pop("monitor_results", None)

        if df is None or df.empty:
            st.warning("No traffic records available.")
            st.stop()

        df = df.head(max_records).copy()
        run_id = uuid.uuid4().hex

        try:

            if mode == "Batch Analysis":

                with st.spinner("Analyzing UAV traffic..."):

                    results = classify_traffic(
                        df, run_id
                    )

            else:

                progress = st.progress(0)
                status_box = st.empty()
                live_metrics = st.empty()

                batches = []
                detected = 0

                for start in range(
                    0, len(df), batch_size
                ):

                    batch = df.iloc[
                        start:start+batch_size
                    ].copy()

                    output = classify_traffic(
                        batch, run_id, start
                    )

                    batches.append(output)

                    detected += int(
                        (output["Status"] == "THREAT").sum()
                    )

                    completed = min(
                        start + batch_size, len(df)
                    )

                    progress.progress(
                        completed / len(df)
                    )

                    status_box.info(
                        f"Replay progress: "
                        f"{completed}/{len(df)}"
                    )

                    with live_metrics.container():
                        a, b = st.columns(2)
                        a.metric("Records Processed", completed)
                        b.metric("Threats Detected", detected)

                    time.sleep(delay)

                results = pd.concat(
                    batches,
                    ignore_index=True
                )

                status_box.success(
                    "Traffic replay completed."
                )

            st.session_state["monitor_results"] = results

        except ValueError as e:
            st.error(str(e))

    if "monitor_results" in st.session_state:
        display_results(
            st.session_state["monitor_results"]
        )


elif page == "Incident History":

    st.title("🚨 Security Incident History")

    with sqlite3.connect("logs/incidents.db") as conn:

        history = pd.read_sql_query(
            "SELECT * FROM incidents ORDER BY id DESC",
            conn
        )

    st.metric(
        "Total Recorded Incidents",
        len(history)
    )

    if history.empty:

        st.info("No security incidents recorded yet.")

    else:

        st.plotly_chart(
            px.bar(
                history["severity"]
                .value_counts()
                .rename_axis("Severity")
                .reset_index(name="Incidents"),
                x="Severity",
                y="Incidents",
                color="Severity",
                title="Incident Severity Distribution",
                color_discrete_map={
                    "CRITICAL": "#dc2626",
                    "HIGH": "#f97316",
                    "MEDIUM": "#eab308",
                    "LOW": "#3b82f6"
                }
            ),
            use_container_width=True
        )

        st.dataframe(
            history,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Export Incident History",
            history.to_csv(index=False),
            "incident_history.csv",
            "text/csv"
        )

        confirm = st.checkbox(
            "Confirm deletion of demonstration incidents"
        )

        if st.button(
            "Clear Incident Database",
            disabled=not confirm
        ):
            clear_incidents()
            st.rerun()


elif page == "Model Evaluation":

    st.title("📊 Machine Learning Evaluation")

    comparison = pd.read_csv(
        "reports/model_comparison.csv"
    )

    st.dataframe(
        comparison.round(4),
        use_container_width=True,
        hide_index=True
    )

    st.image("reports/model_comparison.png")

    st.subheader("Confusion Matrix")
    st.image("reports/confusion_matrix.png")

    st.subheader("Classification Report")

    st.code(
        Path(
            "reports/classification_report.txt"
        ).read_text()
    )

    st.warning(
        "Evaluation uses a stratified record-level "
        "holdout split. Independent capture-session "
        "validation is future work."
    )


elif page == "Explainable AI":

    st.title("🧠 Explainable AI")

    st.write(
        "Global feature importance of the "
        "Random Forest intrusion detection model."
    )

    importance = pd.read_csv(
        "reports/feature_importance.csv"
    )

    fig = px.bar(
        importance.head(15).sort_values(
            "Importance"
        ),
        x="Importance",
        y="Feature",
        orientation="h",
        title="Top 15 Security Features"
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )

    st.dataframe(
        importance,
        use_container_width=True
    )

    st.info(
        "Feature importance explains global model "
        "behavior. It does not establish causation "
        "or explain individual predictions."
    )
