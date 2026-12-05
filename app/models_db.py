"""Modèles de base de données.

User        : compte (admin ou client), forfait, droits (JSON), suspension.
Target      : domaine autorisé pour un client (ajouté par l'admin seul).
Scan        : un scan lancé (statut, profil, résultat JSON, note).
ConsentRecord : trace du consentement à la vérification approfondie.
AuditLog    : journal des actions sensibles.
"""
from __future__ import annotations

import time

from sqlalchemy import (Column, Integer, String, Float, Boolean, Text,
                        ForeignKey, JSON)
from sqlalchemy.orm import relationship

from .db import Base


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    company = Column(String(255), default="")
    role = Column(String(16), default="client")        # client | admin
    plan = Column(String(32), default="gratuit")
    # droits sérialisés (catégories, tests, agressif, limites)
    entitlements = Column(JSON, default=dict)
    verification_status = Column(String(16), default="pending")  # pending|verified|rejected
    verification_note = Column(Text, default="")
    suspended = Column(Boolean, default=False)
    suspended_reason = Column(String(255), default="")
    # Checklist anti-fraude (remplie par l'admin, remparts opérationnels)
    kyc_identity = Column(Boolean, default=False)         # identité vérifiée
    kyc_deposit = Column(Boolean, default=False)          # acompte reçu
    kyc_authorization = Column(Boolean, default=False)    # autorisation signée
    kyc_note = Column(Text, default="")
    created_at = Column(Float, default=time.time)

    targets = relationship("Target", back_populates="owner", cascade="all, delete-orphan")
    scans = relationship("Scan", back_populates="owner", cascade="all, delete-orphan")


class Target(Base):
    __tablename__ = "targets"
    id = Column(Integer, primary_key=True)
    host = Column(String(255), nullable=False, index=True)
    client_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    basis = Column(String(16), default="verified")     # verified|written|override
    reference = Column(String(255), default="")
    added_by = Column(String(255), default="")
    added_at = Column(Float, default=time.time)

    owner = relationship("User", back_populates="targets")


class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True)
    client_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    target = Column(String(255), nullable=False)
    profile = Column(String(32), default="standard")
    status = Column(String(16), default="queued")      # queued|running|done|error
    grade = Column(String(2), default="")
    result = Column(JSON, default=dict)                # ScanResult.to_dict()
    error = Column(Text, default="")
    # lancé par l'admin à la place du client : tous les tests, cible autorisée
    by_admin = Column(Boolean, default=False)
    initiator = Column(String(255), default="")        # e-mail de qui a lancé
    created_at = Column(Float, default=time.time)
    finished_at = Column(Float, nullable=True)

    owner = relationship("User", back_populates="scans")


class Screening(Base):
    """Criblage anti-fraude d'une personne contre des listes publiques.

    Finalité unique anti-fraude, consentement enregistré avant lancement,
    décision prise par un humain. Rétention minimale : l'admin supprime après
    consultation."""
    __tablename__ = "screenings"
    id = Column(Integer, primary_key=True)
    client_id = Column(Integer, ForeignKey("users.id"), nullable=True)  # client concerné
    subject_nom = Column(String(120), default="")
    subject_prenom = Column(String(120), default="")
    subject_dob = Column(String(20), default="")       # optionnel (anti-homonyme)
    subject_country = Column(String(60), default="")   # optionnel
    consent_confirmed = Column(Boolean, default=False)
    consent_note = Column(String(255), default="")
    status = Column(String(16), default="queued")      # queued|running|done|error
    result = Column(JSON, default=dict)                # {matches, count, sources...}
    error = Column(Text, default="")
    created_by = Column(String(255), default="")       # admin qui a lancé
    created_at = Column(Float, default=time.time)
    finished_at = Column(Float, nullable=True)


class ConsentRecord(Base):
    __tablename__ = "consents"
    id = Column(Integer, primary_key=True)
    client_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    scope = Column(String(255), default="verification anti-fraude")
    signed_by = Column(String(255), default="")
    signed_at = Column(Float, default=time.time)
    document_ref = Column(String(255), default="")


class AuditLog(Base):
    __tablename__ = "audit"
    id = Column(Integer, primary_key=True)
    at = Column(Float, default=time.time, index=True)
    actor = Column(String(255), default="")
    action = Column(String(64), default="")
    detail = Column(Text, default="")
