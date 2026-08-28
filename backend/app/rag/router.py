"""
SecureAI Shield — RAG Router
"""

from fastapi import APIRouter, Depends, Query
from app.rag.retriever import rag_retriever
from app.auth.dependencies import get_current_user
from app.models.user import User

router = APIRouter(prefix="/api/rag", tags=["RAG Intelligence"])


@router.get("/search")
async def search_rag(
    query: str = Query(..., min_length=1),
    top_k: int = Query(3, ge=1, le=10),
    user: User = Depends(get_current_user),
):
    """Retrieve grounded security documents from knowledge base."""
    docs = rag_retriever.search_knowledge_base(query, top_k=top_k)
    return {"query": query, "results": docs, "count": len(docs)}
