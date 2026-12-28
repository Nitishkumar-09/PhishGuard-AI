
import streamlit as st
import pandas as pd

from analyzer import analyze_email
from security_checks import run_security_checks

from report_generator import (
    build_report,
    generate_json_report,
    generate_text_report
)


# ==========================================
# 1. PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="PhishGuard AI | Security Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ==========================================
# 2. LOAD CSS
# ==========================================

try:
    with open("assets/style.css", "r", encoding="utf-8") as file:
        st.markdown(
            f"<style>{file.read()}</style>",
            unsafe_allow_html=True
        )
except FileNotFoundError:
    st.warning("CSS file not found. Check assets/style.css")


# ==========================================
# 3. SESSION STATE
# ==========================================

if "history" not in st.session_state:
    st.session_state.history = []

if "current_report" not in st.session_state:
    st.session_state.current_report = None


# ==========================================
# 4. HELPER FUNCTIONS
# ==========================================

def get_kpi_card(title, value, icon):

    return f"""
    <div class="kpi-card">
        <span class="kpi-icon">{icon}</span>
        <div class="kpi-title">{title}</div>
        <div class="kpi-value">{value}</div>
    </div>
    """


def get_status_style(classification):

    if classification == "Phishing":
        return "status-danger"

    elif classification == "Suspicious":
        return "status-warning"

    return "status-success"


# ==========================================
# 5. SIDEBAR
# ==========================================

with st.sidebar:

    st.markdown(
        """
        <div style="padding: 10px 0 20px 0;">
            <div style="font-size: 2.4rem;">🛡️</div>
            <h2 style="margin: 0;">PhishGuard AI</h2>
            <p style="color:#91a1b8; font-size:0.8rem;">
                EMAIL SECURITY CENTER
            </p>
        </div>
        """,
        unsafe_allow_html=True
    )

    st.divider()

    page = st.radio(
        "NAVIGATION",
        [
            "Dashboard",
            "Email Analysis",
            "Analysis History",
            "About Project"
        ],
        label_visibility="visible"
    )

    st.divider()

    st.markdown("### System Status")

    st.markdown(
        """
        <p>
            <span style="color:#20c997;">●</span>
            Application Active
        </p>
        <p>
            <span style="color:#20c997;">●</span>
            Python Security Engine
        </p>
        <p>
            <span style="color:#4d8dff;">●</span>
            Groq AI Integration
        </p>
        """,
        unsafe_allow_html=True
    )

    st.divider()

    st.caption("PhishGuard AI v1.0.0")
    st.caption("Developed with Python + AI")


# ==========================================
# 6. DASHBOARD
# ==========================================

if page == "Dashboard":

    history = st.session_state.history

    total = len(history)

    phishing = sum(
        1 for item in history
        if item["ai"]["classification"] == "Phishing"
    )

    suspicious = sum(
        1 for item in history
        if item["ai"]["classification"] == "Suspicious"
    )

    legitimate = sum(
        1 for item in history
        if item["ai"]["classification"] == "Legitimate"
    )

    st.markdown(
        """
        <div class="hero-card">
            <div class="hero-label">
                CYBERSECURITY OPERATIONS CENTER
            </div>
            <h2>Welcome to PhishGuard AI</h2>
            <p>
                Monitor email threats, investigate suspicious
                messages and analyze phishing indicators
                using Artificial Intelligence and Python.
            </p>
        </div>
        """,
        unsafe_allow_html=True
    )

    st.markdown("## Security Overview")

    # KPI cards

    c1, c2, c3, c4 = st.columns(4)

    with c1:
        st.markdown(
            get_kpi_card(
                "Total Analyses",
                total,
                "📧"
            ),
            unsafe_allow_html=True
        )

    with c2:
        st.markdown(
            get_kpi_card(
                "Phishing Detected",
                phishing,
                "🚨"
            ),
            unsafe_allow_html=True
        )

    with c3:
        st.markdown(
            get_kpi_card(
                "Suspicious Emails",
                suspicious,
                "⚠️"
            ),
            unsafe_allow_html=True
        )

    with c4:
        st.markdown(
            get_kpi_card(
                "Legitimate Emails",
                legitimate,
                "✅"
            ),
            unsafe_allow_html=True
        )

    st.markdown("## Threat Intelligence Overview")

    left, right = st.columns([1.2, 1])

    with left:

        st.markdown(
            '<div class="panel"><div class="panel-title">'
            'Email Classification'
            '</div></div>',
            unsafe_allow_html=True
        )

        if total > 0:

            chart_data = pd.DataFrame({
                "Classification": [
                    "Phishing",
                    "Suspicious",
                    "Legitimate"
                ],
                "Emails": [
                    phishing,
                    suspicious,
                    legitimate
                ]
            })

            st.bar_chart(
                chart_data.set_index("Classification"),
                color="#4d8dff",
                height=260
            )

        else:

            st.info(
                "No analysis data available. Analyze an email "
                "to populate the dashboard."
            )

    with right:

        st.markdown(
            '<div class="panel"><div class="panel-title">'
            'System Capabilities'
            '</div>'
            '<p>🧠 AI-powered email classification</p>'
            '<p>🔍 Suspicious URL inspection</p>'
            '<p>🔐 Credential request detection</p>'
            '<p>📊 Heuristic risk scoring</p>'
            '<p>📄 Downloadable security reports</p>'
            '</div>',
            unsafe_allow_html=True
        )

    st.markdown("## Recent Activity")

    if history:

        recent_rows = []

        for item in history[:5]:

            recent_rows.append({
                "Classification": item["ai"]["classification"],
                "AI Risk": item["ai"]["risk_level"],
                "Heuristic Score": (
                    item["security"]["heuristic_score"]
                ),
                "URLs": item["security"]["url_count"]
            })

        st.dataframe(
            pd.DataFrame(recent_rows),
            use_container_width=True,
            hide_index=True
        )

    else:

        st.info("Your recent analysis activity will appear here.")

    st.markdown(
        """
        <div class="footer">
            PhishGuard AI | Intelligent Email Security Platform
        </div>
        """,
        unsafe_allow_html=True
    )


# ==========================================
# 7. EMAIL ANALYSIS
# ==========================================

elif page == "Email Analysis":

    st.title("Email Security Analysis")

    st.caption(
        "Investigate email content using AI and independent Python checks."
    )

    st.markdown(
        '<div class="panel">'
        '<div class="panel-title">Email Investigation</div>'
        '<p>Paste the email content you want to investigate.</p>'
        '</div>',
        unsafe_allow_html=True
    )

    email_text = st.text_area(
        "Email Content",
        height=250,
        placeholder=(
            "Subject: Urgent Account Verification\n\n"
            "Dear Customer,\n"
            "Your account requires immediate verification.\n"
            "Please review this email carefully."
        )
    )

    st.caption(
        "Do not submit confidential email data without authorization."
    )

    if st.button(
        "🔍 Start Security Analysis",
        type="primary",
        use_container_width=True
    ):

        if not email_text.strip():

            st.warning("Please enter email content.")

        elif len(email_text) > 12000:

            st.warning(
                "Email content must be 12,000 characters or fewer."
            )

        else:

            try:

                with st.spinner(
                    "Analyzing email using AI and Python..."
                ):

                    ai_result = analyze_email(email_text)

                    security_result = run_security_checks(
                        email_text
                    )

                    report = build_report(
                        email_text,
                        ai_result,
                        security_result
                    )

                    st.session_state.current_report = report

                    st.session_state.history.insert(
                        0,
                        {
                            "ai": ai_result,
                            "security": security_result,
                            "report": report
                        }
                    )

                    st.session_state.history = (
                        st.session_state.history[:20]
                    )

                st.success("Email analysis completed!")

            except Exception as error:

                st.error("Unable to complete analysis.")
                st.exception(error)

    # Display results

    report = st.session_state.current_report

    if report:

        ai = report["ai_analysis"]

        security = report["python_security_analysis"]

        st.divider()

        st.markdown("## Analysis Results")

        classification_style = get_status_style(
            ai["classification"]
        )

        st.markdown(
            f"""
            <div class="panel">
                <span class="{classification_style}">
                    {ai["classification"].upper()}
                </span>
                <h2 style="margin-top:18px;">
                    Email Security Assessment
                </h2>
                <p>{ai["explanation"]}</p>
            </div>
            """,
            unsafe_allow_html=True
        )

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "AI Risk Level",
            ai["risk_level"]
        )

        c2.metric(
            "AI Confidence Estimate",
            f'{ai["confidence"]}%'
        )

        c3.metric(
            "Heuristic Score",
            f'{security["heuristic_score"]}/100'
        )

        st.progress(
            security["heuristic_score"] / 100
        )

        st.caption(
            "Heuristic score is based on configured rules, "
            "not a calibrated probability."
        )

        st.markdown("## Detection Indicators")

        left, right = st.columns(2)

        with left:

            st.markdown(
                '<div class="panel">'
                '<div class="panel-title">🧠 AI Indicators</div>',
                unsafe_allow_html=True
            )

            for indicator in ai["indicators"]:

                st.write("•", indicator)

            st.markdown("</div>", unsafe_allow_html=True)

        with right:

            st.markdown(
                '<div class="panel">'
                '<div class="panel-title">🔍 Python Indicators</div>',
                unsafe_allow_html=True
            )

            for indicator in security["indicators"]:

                st.write("•", indicator)

            st.markdown("</div>", unsafe_allow_html=True)

        st.markdown("## Extracted URLs")

        if security["urls"]:

            url_rows = []

            for item in security["urls"]:

                url_rows.append({
                    "URL": item["url"],
                    "Hostname": item["hostname"],
                    "Security Flags": (
                        ", ".join(item["flags"])
                        if item["flags"]
                        else "No configured pattern detected"
                    )
                })

            st.dataframe(
                pd.DataFrame(url_rows),
                use_container_width=True,
                hide_index=True
            )

        else:

            st.info("No URLs were identified.")

        st.markdown("## Recommended Action")

        st.info(ai["recommended_action"])

        st.markdown("## Download Security Report")

        col1, col2 = st.columns(2)

        with col1:

            st.download_button(
                "📄 Download JSON",
                data=generate_json_report(report),
                file_name="phishguard_report.json",
                mime="application/json",
                use_container_width=True
            )

        with col2:

            st.download_button(
                "📝 Download TXT",
                data=generate_text_report(report),
                file_name="phishguard_report.txt",
                mime="text/plain",
                use_container_width=True
            )


# ==========================================
# 8. ANALYSIS HISTORY
# ==========================================

elif page == "Analysis History":

    st.title("Analysis History")

    st.caption(
        "Review your latest email security investigations."
    )

    history = st.session_state.history

    if not history:

        st.info("No email analyses have been performed yet.")

    else:

        rows = []

        for index, item in enumerate(history, start=1):

            rows.append({
                "No.": index,
                "Classification": item["ai"]["classification"],
                "AI Risk": item["ai"]["risk_level"],
                "Heuristic Score": (
                    item["security"]["heuristic_score"]
                ),
                "URLs": item["security"]["url_count"]
            })

        st.dataframe(
            pd.DataFrame(rows),
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        if st.button("🗑️ Clear Analysis History"):

            st.session_state.history = []

            st.session_state.current_report = None

            st.rerun()


# ==========================================
# 9. ABOUT PROJECT
# ==========================================

elif page == "About Project":

    st.title("About PhishGuard AI")

    st.markdown(
        """
        <div class="hero-card">
            <div class="hero-label">PROJECT INFORMATION</div>
            <h2>AI-Powered Phishing Detection</h2>
            <p>
                PhishGuard AI combines large language model analysis
                with deterministic Python security checks to help
                identify potentially malicious email content.
            </p>
        </div>
        """,
        unsafe_allow_html=True
    )

    st.markdown("## Technology Stack")

    c1, c2, c3 = st.columns(3)

    c1.markdown(
        '<div class="panel"><h3>🐍 Python</h3>'
        '<p>Security rules and URL analysis</p></div>',
        unsafe_allow_html=True
    )

    c2.markdown(
        '<div class="panel"><h3>🧠 Groq AI</h3>'
        '<p>AI-based email classification</p></div>',
        unsafe_allow_html=True
    )

    c3.markdown(
        '<div class="panel"><h3>📊 Streamlit</h3>'
        '<p>Interactive security dashboard</p></div>',
        unsafe_allow_html=True
    )

    st.markdown("## Project Features")

    st.write("""
    - AI-powered email classification.
    - URL extraction and suspicious pattern inspection.
    - Credential request detection.
    - Social engineering analysis.
    - Rule-based heuristic scoring.
    - Downloadable security reports.
    - Analysis history.
    """)

    st.warning(
        "PhishGuard AI provides preliminary analysis. "
        "It does not replace professional security tools, "
        "live threat intelligence or human investigation."
    )


# ==========================================
# 10. FOOTER
# ==========================================

st.markdown(
    """
    <div class="footer">
        © 2026 PhishGuard AI |
        Built with Python, Groq AI and Streamlit
    </div>
    """,
    unsafe_allow_html=True
)
