package deadline_test

import (
	"fmt"
	"time"

	"github.com/djylb/netx/deadline"
)

func ExampleNew() {
	d := deadline.New(deadline.Config{})
	defer d.Stop()

	wait := d.Done()
	d.Set(time.Now().Add(-time.Second))
	<-wait
	fmt.Println("expired")
	// Output: expired
}
