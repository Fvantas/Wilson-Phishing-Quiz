import streamlit as st
from phrases import urgency_phrases, threat_phrases, generic_greetings, bait_phrases, suspicious_subjects, url_shorteners, risky_tlds
from urllib.parse import urlparse

st.set_page_config(page_title="Phishing Risk Analyzer", layout="centered")

st.title("Phishing Emails and Link Risk Analyzer")
st.caption("A practical, preliminary security tool designed to spot common phishing tactics.")

with st.expander("**Disclaimer** - What YOU Should Know"):
    st.markdown("""
    * **Preliminary App** - This app is not a guarantee. This tool uses rule-based detection to detect and flag common phishing patterns. A **LOW RISK** score is not a guarantee an email is safe.
    * **Privacy** - Do not paste passwords, Social Security numbers, or sensitive personal information into this analyzer.
    * **Always Verify** - Always verify suspicious messages through an official website or contact your IT department directly.
    """)

st.divider()

tab1, tab2, tab3 = st.tabs(["Email Analyzer", "Link Risk Inspector", "About"])

with tab1:
    flags = 0
    detected = []

    subject = st.text_input("Email Subject", placeholder="e.g., URGENT: Action Required on Your Account")
    body = st.text_area("Email Body", placeholder="Paste the suspicious email message here...", height=160)


    if st.button("Analyze", type="primary"):
        if not subject.strip() and not body.strip():
            st.warning("Please enter an email subject or body to analyze.")
        else:
            for phrase in urgency_phrases:
                if phrase in body.lower():
                    detected.append(f"Urgency flag detected: '{phrase}'")
                    flags += 1
            for phrase in threat_phrases:
                if phrase in body.lower():
                    detected.append(f"Threat flag detected: '{phrase}'")
                    flags += 1
            for phrase in generic_greetings:
                if phrase in body.lower():
                    detected.append(f"Generic Greeting flag detected: '{phrase}'")
                    flags += 1
            for phrase in bait_phrases:
                if phrase in body.lower():
                    detected.append(f"Credential Bait flag detected: '{phrase}'")
                    flags += 1
            for title in suspicious_subjects:
                if title in subject.lower():
                    detected.append(f"Suspicious Subject flag detected: '{title}'")
                    flags += 1

            if flags == 0:
                st.success("Low Risk.")
            elif flags == 1:
                st.warning("Medium Risk.")
            else:
                st.error("High Risk!")

            for item in detected:
                st.warning(item)

with tab2:
    
    url = st.text_input("Suspicious Link / URL", placeholder="e.g., http://please-verify.xyz")
    if st.button("Analyze Link", type="primary"):
        if not url.strip():
            st.warning("Please enter a URL.")
        else:
            link_flags = 0
            link_detected = []
            parsed = urlparse(url.strip().lower())
            if parsed.scheme == "http":
                link_detected.append(f"Link isn't secure.")
                link_flags += 1
            if "@" in url:
                link_detected.append(f"Ignored browser using @.")
                link_flags += 1
            for shorteners in url_shorteners:
                if shorteners == parsed.netloc:
                    link_detected.append(f"URL Shortener used.")
                    link_flags += 1
            for tld in risky_tlds:
                if parsed.netloc.endswith(tld):
                    link_detected.append(f"Risky TLD detected.")
                    link_flags += 1

            if link_flags == 0:
                st.success("Low Risk.")
            elif link_flags == 1:
                st.warning("Medium Risk.")
            else:
                st.error("High Risk!")

            for item in link_detected:
                st.warning(item)


with tab3:
    st.subheader("Why I Built This")
    st.write(
        "After observing compromised accounts happen from common phishing scams inside my school, "
        "I built a preliminary screening tool "
        "designed to help students AND staff spot these red flags before clicking malicious links and entering sensitive information."
    )

    st.subheader("About the Developer")
    st.write(
        "Built by **Cayden Battle** (Class of 2028) — Python Programmer (PCEP Certified) "
        "and aspiring cybersecurity leader."
    )


st.divider()

st.caption("Built by [Fvantas](https://github.com/Fvantas). | v1.1")