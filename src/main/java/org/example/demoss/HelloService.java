package org.example.demoss;

import org.springframework.stereotype.Service;

@Service // "나는 비즈니스 로직을 담당하는 부품(Bean)이야!"라고 Spring에게 등록
public class HelloService {

    public String makeGreeting() {
        return "Service 계층 분리 및 DI까지 완벽 성공!";
    }
}
