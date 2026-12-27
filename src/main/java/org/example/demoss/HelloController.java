package org.example.demoss; // 맨 윗줄 패키지 이름은 기존 파일과 똑같이 맞춰주세요!

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HelloController {

    // 1. 주방장(Service)을 연결할 변수 선언 (new HelloService()를 직접 하지 않음!)
    private final HelloService helloService;

    // 2. 생성자 주입 (DI): Spring이 실행될 때 알아서 HelloService 객체를 이 빈칸에 꽂아줌
    public HelloController(HelloService helloService) {
        this.helloService = helloService;
    }

    @GetMapping("/hello")
    public String hello() {
        // 3. 실제 일은 주방장에게 시키고 결과만 받아서 손님에게 전달
        return helloService.makeGreeting();
    }
}