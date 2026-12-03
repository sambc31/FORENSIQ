def model(events):
    try:
        import pandas as pd
        from sklearn.ensemble import IsolationForest
    except ImportError:
        return {"message":"Install the optional analysis dependencies to enable Isolation Forest."}
    records = [{"minute":e["time_key"][:16],"basis":e["time_basis"],"actor":e["username"] or e["ip"] or e["domain"],
                "failed":int(e["status"]=="failed"),"connections":int(e["event_type"]=="network")} for e in events]
    if not records:
        return {"message":"Import timestamped records to enable analysis."}
    frame = pd.DataFrame(records).groupby(["basis","minute","actor"]).agg(
        frequency=("actor","size"),failed=("failed","sum"),connections=("connections","sum")).reset_index()
    cols = ["frequency","failed","connections"]
    if len(frame)<24 or len(frame[cols].drop_duplicates())<2:
        return {"message":"At least 24 account-minute groups and two distinct feature vectors are required."}
    forest = IsolationForest(n_estimators=100,random_state=16,contamination="auto").fit(frame[cols])
    frame["score"] = forest.decision_function(frame[cols])
    frame["pattern"] = frame.score.map(lambda s:"Unusual" if s<0 else "Ordinary")
    return {"rows":frame.to_dict("records"),"configuration":"100 trees · seed 16 · contamination auto · decision score below 0 is unusual. Small or repetitive samples limit reliability. Human verification required."}
