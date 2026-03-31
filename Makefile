CXX = g++
CXXFLAGS = -std=c++17 -O2 -pthread

TARGET = sniffer

all:
	$(CXX) $(CXXFLAGS) sniffer.cpp -o $(TARGET)

run: all
	sudo ./sniffer

clean:
	rm -f $(TARGET)
