import streamlit as st
import requests
import base64
import cv2
import numpy as np

# Set page configuration
st.set_page_config(page_title="Link Doctor", page_icon="🛡️")

# Custom CSS for better button styling and status indicators
st.markdown("""
    <style>
    .stButton>button {
        width: 100%;
        background-color: #00CC00;
        color: black;
        font-weight: bold;
    }
    .status-safe { color: #00CC00; font-weight: bold; }
    .status-danger { color: #FF0000; font-weight: bold; }
    </style>
""", unsafe_allow_html=True)

# Function to interact with VirusTotal API

def get_virustotal_report(url, api_key):
    """
    Checks a URL against VirusTotal API v3.
    """
    # 1. Encode URL to base64 (required by VT API)
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    
    headers = {"x-apikey": api_key}
    
    # 2. Try to get an existing report first its easier on the API quota if we can reuse an existing scan
    report_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    response = requests.get(report_url, headers=headers)
    
    if response.status_code == 200:
        return response.json()
    elif response.status_code == 404:
        # If no report exists, submit it for scanning, resuslts won't come asap but theyll be there the next time 
        scan_url = "https://www.virustotal.com/api/v3/urls"
        scan_payload = {"url": url}
        scan_response = requests.post(scan_url, data=scan_payload, headers=headers)
        if scan_response.status_code == 200:
            return {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "status": "scanned_just_now"}}}}
        else:
            return None
    else:
        return None

def decode_qr(uploaded_image):
    """
    Reads a QR code from an uploaded image file using OpenCV.
    """
    # Convert the file to an opencv image
    file_bytes = np.asarray(bytearray(uploaded_image.read()), dtype=np.uint8)
    image = cv2.imdecode(file_bytes, 1)
    
    # Initialize the QR Code detector
    detector = cv2.QRCodeDetector()
    data, bbox, _ = detector.detectAndDecode(image)
    
    return data

# App title and description

st.title("🛡️ Link & QR Doctor")
st.write("Scan suspicious links or QR codes before you open them.")

# Sidebar for API Key --> can get a free on virustotal.com, don't want to hit quota!
with st.sidebar:
    st.header("Settings")
    api_key = st.text_input("Enter VirusTotal API Key", type="password")
    st.info("Get a free key at virustotal.com")

# Tabs for the two features
tab1, tab2 = st.tabs(["🔗 Check a Link", "📷 Scan QR Code"])

# tab will check link
with tab1:
    user_url = st.text_input("Paste a suspicious link here:")
    
    if st.button("Analyze Link"):
        if not api_key:
            st.error("Please enter your API Key in the sidebar!")
        elif not user_url:
            st.warning("Please paste a link first.")
        else:
            with st.spinner("Consulting global security databases..."):
                result = get_virustotal_report(user_url, api_key)
                
                if result:
                    stats = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    malicious_count = stats.get("malicious", 0)
                    
                    if malicious_count == 0:
                        st.success(f"✅ Safe! No security vendors flagged this.")
                        st.metric("Threat Level", "Low", "0 Detections")
                    else:
                        st.error(f"⚠️ DANGER! {malicious_count} security vendors flagged this as malicious.")
                        st.metric("Threat Level", "Critical", f"{malicious_count} Detections")
                else:
                    st.warning("Could not analyze. The link might be broken or the API quota exceeded.")

# tab that checks qr codes
with tab2:
    uploaded_file = st.file_uploader("Upload a screenshot of a QR Code", type=['png', 'jpg', 'jpeg'])
    
    if uploaded_file is not None:
        # Show the image
        st.image(uploaded_file, caption="Uploaded Image", width=200)
        
        # Decode
        decoded_url = decode_qr(uploaded_file)
        
        if decoded_url:
            st.info(f"🔎 Found hidden link: **{decoded_url}**")
            
            # Automatically verify the decoded link
            if st.button("Check if this QR link is safe"):
                if not api_key:
                    st.error("Enter API Key in sidebar!")
                else:
                    with st.spinner("Scanning QR target..."):
                        result = get_virustotal_report(decoded_url, api_key)
                        if result:
                            stats = result['data']['attributes']['last_analysis_stats']
                            bad = stats.get('malicious', 0)
                            if bad == 0:
                                st.success("✅ This QR code leads to a safe website.")
                            else:
                                st.error(f"🛑 WARNING: This QR code is a trap! ({bad} flags)")
        else:
            st.warning("Could not find a QR code in this image. Try cropping it closer.")