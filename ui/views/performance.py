import pandas as pd
import plotly.express as px
import streamlit as st
import config
from ui.api_client import APIClient


def render(client: APIClient) -> None:
    """Render model evaluation metrics, confusion matrices, and feature importances."""
    metrics, err = client.get_metrics()
    if err:
        st.error(f"Could not load performance metrics: {err}")
        st.info("Train models first: `python -m src.training.train`")
        return

    if not metrics:
        st.warning("No metrics data returned from server.")
        return

    rf_data = metrics.get("RandomForest", {})
    xgb_data = metrics.get("XGBoost", {})

    with st.container(border=True):
        st.subheader("Model comparison")
        comparison = pd.DataFrame({
            "Metric": [
                "Binary accuracy",
                "Precision",
                "Recall",
                "F1-score",
                "ROC-AUC",
                "False positive rate",
                "Multi-class accuracy",
                "Macro F1",
            ],
            "Random Forest": [
                f"{rf_data.get('binary', {}).get('accuracy', 0.0):.4f}",
                f"{rf_data.get('binary', {}).get('precision', 0.0):.4f}",
                f"{rf_data.get('binary', {}).get('recall', 0.0):.4f}",
                f"{rf_data.get('binary', {}).get('f1', 0.0):.4f}",
                f"{rf_data.get('binary', {}).get('roc_auc', 0.0):.4f}",
                f"{rf_data.get('binary', {}).get('false_positive_rate', 0.0):.4f}",
                f"{rf_data.get('multiclass', {}).get('accuracy', 0.0):.4f}",
                f"{rf_data.get('multiclass', {}).get('macro_f1', 0.0):.4f}",
            ],
            "XGBoost": [
                f"{xgb_data.get('binary', {}).get('accuracy', 0.0):.4f}",
                f"{xgb_data.get('binary', {}).get('precision', 0.0):.4f}",
                f"{xgb_data.get('binary', {}).get('recall', 0.0):.4f}",
                f"{xgb_data.get('binary', {}).get('f1', 0.0):.4f}",
                f"{xgb_data.get('binary', {}).get('roc_auc', 0.0):.4f}",
                f"{xgb_data.get('binary', {}).get('false_positive_rate', 0.0):.4f}",
                f"{xgb_data.get('multiclass', {}).get('accuracy', 0.0):.4f}",
                f"{xgb_data.get('multiclass', {}).get('macro_f1', 0.0):.4f}",
            ],
        })
        st.dataframe(comparison, hide_index=True, width="stretch", alt="Random Forest vs XGBoost metrics")

    tab_rf, tab_xgb = st.tabs(["Random Forest", "XGBoost"])
    labels = config.ATTACK_CLASSES

    for model_name, mdata, tab in [("Random Forest", rf_data, tab_rf), ("XGBoost", xgb_data, tab_xgb)]:
        with tab:
            with st.container(horizontal=True):
                st.metric("ROC-AUC", f"{mdata.get('binary', {}).get('roc_auc', 0.0):.4f}", border=True)
                st.metric("False positive rate", f"{mdata.get('binary', {}).get('false_positive_rate', 0.0):.2%}", border=True)
                st.metric("Macro F1", f"{mdata.get('multiclass', {}).get('macro_f1', 0.0):.4f}", border=True)

            col_cm, col_feat = st.columns(2)

            with col_cm:
                with st.container(border=True):
                    st.subheader("Confusion matrix")
                    cm = mdata.get("multiclass", {}).get("confusion_matrix")
                    if cm:
                        fig_cm = px.imshow(
                            cm,
                            x=labels[: len(cm)],
                            y=labels[: len(cm)],
                            labels=dict(x="Predicted", y="Actual", color="Count"),
                            color_continuous_scale="Blues",
                            text_auto=True,
                        )
                        fig_cm.update_layout(margin=dict(t=16, b=16, l=16, r=16))
                        st.plotly_chart(fig_cm, width="stretch", alt=f"{model_name} confusion matrix")

            with col_feat:
                with st.container(border=True):
                    st.subheader("Top 15 feature importances")
                    top_feats = mdata.get("top_features", [])
                    if top_feats:
                        df_feat = pd.DataFrame(top_feats).sort_values("importance", ascending=True)
                        fig_feat = px.bar(
                            df_feat,
                            x="importance",
                            y="feature",
                            orientation="h",
                        )
                        fig_feat.update_layout(
                            xaxis_title="Importance",
                            yaxis_title="",
                            margin=dict(t=16, b=16, l=16, r=16),
                        )
                        st.plotly_chart(fig_feat, width="stretch", alt=f"{model_name} top features")
