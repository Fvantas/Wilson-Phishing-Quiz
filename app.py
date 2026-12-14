import streamlit as st
from phrases import urgency_phrases, threat_phrases, generic_greetings, bait_phrases, suspicious_subjects

st.set_page_config(page_title="Phishing Risk Analyzer", page_icon="🛡️", layout="centered")

st.title("Phishing Emails Risk Analyzer")
st.caption("A practical, preliminary security tool designed to spot common phishing tactics.")

with st.expander("**Disclaimer** - What YOU Should Know"):
    st.markdown("""
    * **Preliminary App** - This app is not a guarantee. This tool uses rule-based detection to detect and flag common phishing patterns. A **LOW RISK** score is not a guarantee an email is safe.
    * **Privacy** - Do not paste passwords, Social Security numbers, or sensitive personal information into this analyzer.
    * **Always Verify** - Always verify suspicious messages through an official website or contact your IT department directly.
    """)

flags = 0
detected = []

subject = st.text_input("Email Subject")
body = st.text_area("Email Body")

if st.button("Analyze"):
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

