#!/usr/bin/groovy
package dev.agentsec

class AgentSecException extends Exception {

    AgentSecException(String msg) {
        super("[AGENT-SEC][ERROR] $msg")
    }
}
