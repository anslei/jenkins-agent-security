#!/usr/bin/groovy
package dev.agentsec

class InvalidPropertyException extends AgentSecException {

    InvalidPropertyException(String msg) {
        super(msg)
    }
}
