package dev.aegis.controlplane.domain;

/** ADMIN manages users and policy; OPERATOR runs tasks and decides approvals; VIEWER reads. */
public enum Role {
    ADMIN,
    OPERATOR,
    VIEWER
}
