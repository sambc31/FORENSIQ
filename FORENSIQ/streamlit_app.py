import threading
import streamlit as st
import streamlit.components.v1 as components
import pandas as pd
import plotly.express as px
from contextlib import closing
from app import server
from database import connect,snapshot

st.set_page_config(page_title="FORENSIQ",layout="wide",initial_sidebar_state="collapsed")
@st.cache_resource
def local_workspace():
    service=server(0)
    threading.Thread(target=service.serve_forever,daemon=True).start()
    return service.server_port

work,plots=st.tabs(["Investigation workspace","Interactive charts"])
with work:
    components.iframe(f"http://127.0.0.1:{local_workspace()}",height=950,scrolling=True)
with plots:
    st.button("Refresh case charts")
    with closing(connect()) as db:
        cases={r[0]:r[1] for r in db.execute("SELECT id,json_extract(data,'$.title') FROM cases")}
        if cases:
            cid=st.selectbox("Case",cases.keys(),format_func=lambda k:cases[k]+" · "+k)
            state=snapshot(db,cid)
            if state["events"]:
                df=pd.DataFrame(state["events"])
                st.plotly_chart(px.bar(df.groupby("source").size().reset_index(name="Records"),x="source",y="Records",title="Records by evidence source"))
                st.plotly_chart(px.histogram(df,x="event_type",title="Artifact categories"))
            if state["findings"]:
                f=pd.DataFrame(state["findings"])
                st.plotly_chart(px.pie(f,names="severity",hole=.65,title="Finding priorities"))
                st.plotly_chart(px.histogram(f,x="score",title="Priority scores"))
        else:
            st.info("Load a demo or create a case in the investigation workspace.")
