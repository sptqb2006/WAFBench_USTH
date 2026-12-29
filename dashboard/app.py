#!/usr/bin/env python3
"""WAFBench dashboard (Streamlit, port 8501). This file only defines the menu."""

import streamlit as st

st.navigation([
    st.Page("pages/1_Overview.py", title="Results", url_path="results", default=True),
    st.Page("pages/2_Case_Explorer.py", title="Cases", url_path="cases"),
    st.Page("pages/3_Evidence_Viewer.py", title="Evidence", url_path="evidence"),
    st.Page("pages/4_Live_Demo.py", title="Try a request", url_path="try"),
]).run()
