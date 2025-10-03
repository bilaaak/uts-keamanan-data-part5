import streamlit as st
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64
from PIL import Image
import io
import tempfile
import uuid
import os

# ================== Styling ==================
st.set_page_config(page_title="UTS Keamanan Data", page_icon="🔐", layout="centered")

st.markdown("""
    <style>
    body {
        background: linear-gradient(135deg, #ffe6f0 0%, #ffd6eb 100%);
    }
    .main {
        background: transparent;
    }
    h1, h2, h3 {
        text-align: center;
        color: #c2185b;
        font-family: 'Trebuchet MS', sans-serif;
    }
    .stTextInput>div>div>input, .stTextArea textarea {
        background-color: #fff0f5;
        border: 1px solid #f8bbd0;
        border-radius: 10px;
    }
    .stButton button {
        background-color: #f48fb1;
        color: white;
        border-radius: 10px;
        padding: 0.4rem 1rem;
        font-weight: bold;
        border: none;
    }
    .stButton button:hover {
        background-color: #ec407a;
        color: white;
    }
    .stRadio>div {
        background-color: #ffe6f0;
        padding: 0.5rem;
        border-radius: 10px;
    }
    .stTabs [data-baseweb="tab-list"] {
        justify-content: center;
    }
    .stTabs [data-baseweb="tab"] {
        background-color: #ffd6eb;
        color: #c2185b;
        border-radius: 10px 10px 0 0;
        margin: 0 3px;
        padding: 0.4rem 1rem;
    }
    .stTabs [aria-selected="true"] {
        background-color: #f48fb1;
        color: white !important;
    }
    /* Hiasan animasi */
    .decor-left {
        position: fixed;
        top: 20%;
        left: 10px;
        font-size: 40px;
        opacity: 0.4;
        animation: float 4s ease-in-out infinite;
    }
    .decor-right {
        position: fixed;
        bottom: 15%;
        right: 15px;
        font-size: 45px;
        opacity: 0.4;
        animation: float 5s ease-in-out infinite alternate;
    }
    @keyframes float {
        0% { transform: translateY(0px); }
        50% { transform: translateY(-15px); }
        100% { transform: translateY(0px); }
    }
    </style>

    <div class="decor-left">🌸</div>
    <div class="decor-right">💫</div>
""", unsafe_allow_html=True)


# ================== AES Functions ==================
def encrypt_aes(plaintext, key):
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode())
    return base64.b64encode(cipher.nonce + tag + ciphertext).decode()

def decrypt_aes(enc_text, key):
    raw = base64.b64decode(enc_text)
    nonce, tag, ciphertext = raw[:16], raw[16:32], raw[32:]
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag).decode()

# ================== Stego Functions ==================
DELIM = '1111111111111110'

def _save_as_png_if_needed(uploaded_file):
    if uploaded_file.type in ["image/png"]:
        return uploaded_file
    img = Image.open(uploaded_file).convert("RGB")
    tmp_path = os.path.join(tempfile.gettempdir(), f"{uuid.uuid4().hex}.png")
    img.save(tmp_path, "PNG")
    return tmp_path

def encode_image(input_image, secret_message):
    img = Image.open(input_image)
    if img.mode != 'RGB':
        img = img.convert('RGB')
    binary_msg = ''.join([format(ord(i), "08b") for i in secret_message]) + DELIM
    data_index = 0
    pixels = list(img.getdata())
    new_pixels = []
    for pixel in pixels:
        px = list(pixel)
        for n in range(3):
            if data_index < len(binary_msg):
                px[n] = (px[n] & ~1) | int(binary_msg[data_index])
                data_index += 1
        new_pixels.append(tuple(px))
    img.putdata(new_pixels)
    output = io.BytesIO()
    img.save(output, format="PNG")
    return output.getvalue()

def decode_image(uploaded_file):
    img = Image.open(uploaded_file)
    pixels = list(img.getdata())
    bits = ""
    for pixel in pixels:
        for n in range(3):
            bits += str(pixel[n] & 1)
    chars = [bits[i:i+8] for i in range(0, len(bits), 8)]
    message = ""
    for i in range(len(chars)-1):
        if chars[i] + chars[i+1] == DELIM:
            break
        try:
            message += chr(int(chars[i], 2))
        except:
            pass
    return message

# ================== UI ==================
st.title("🔐 UTS Keamanan Data & Informasi")
st.write("<p style='text-align:center;'>Demo AES & Steganografi LSB dengan tampilan cantik 💖</p>", unsafe_allow_html=True)

tabs = st.tabs(["🧠 AES (Kasus 1)", "🖼️ Steganografi (Kasus 4)"])

# ================== Tab 1 - AES ==================
with tabs[0]:
    st.header("AES Encryption / Decryption")

    key_opt = st.radio("Pilih opsi kunci:", ["Generate baru", "Masukkan manual"], horizontal=True)

    if key_opt == "Generate baru":
        key = get_random_bytes(16)
        key_b64 = base64.b64encode(key).decode()
        st.success(f"Kunci AES (base64): {key_b64}")
    else:
        key_b64 = st.text_input("Masukkan kunci AES (base64):")
        try:
            key = base64.b64decode(key_b64.encode())
        except:
            key = None

    plaintext = st.text_area("Plaintext:")
    if st.button("🔒 Encrypt"):
        if key and plaintext:
            ciphertext = encrypt_aes(plaintext, key)
            st.text_area("Ciphertext:", ciphertext, height=100)
        else:
            st.error("Isi plaintext dan kunci dulu.")

    ciphertext_in = st.text_area("Ciphertext untuk didekripsi:")
    if st.button("🔓 Decrypt"):
        if key and ciphertext_in:
            try:
                decrypted = decrypt_aes(ciphertext_in, key)
                st.success(f"Hasil dekripsi: {decrypted}")
            except Exception as e:
                st.error(f"Error: {e}")
        else:
            st.error("Isi ciphertext dan kunci dulu.")

# ================== Tab 2 - Steganografi ==================
with tabs[1]:
    st.header("Steganografi LSB")

    mode = st.radio("Pilih mode:", ["Sisipkan Pesan", "Ekstrak Pesan"], horizontal=True)

    if mode == "Sisipkan Pesan":
        uploaded = st.file_uploader("Pilih gambar (png/jpg/jpeg):", type=["png", "jpg", "jpeg"])
        secret = st.text_area("Pesan rahasia:")
        if st.button("Sisipkan"):
            if uploaded and secret:
                png_path = _save_as_png_if_needed(uploaded)
                stego_bytes = encode_image(png_path, secret)
                st.success("Pesan berhasil disisipkan! 🎉")
                st.download_button("Download Stego Image", data=stego_bytes, file_name="stego.png", mime="image/png")
            else:
                st.error("Pilih gambar dan isi pesan.")

    else:
        stego_file = st.file_uploader("Pilih gambar stego (PNG):", type=["png"])
        if st.button("Ekstrak"):
            if stego_file:
                msg = decode_image(stego_file)
                st.success(f"Pesan tersembunyi: {msg}")
            else:
                st.error("Upload gambar dulu.")
